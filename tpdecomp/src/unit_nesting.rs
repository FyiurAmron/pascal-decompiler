//! Unit rendering must refresh the child's frame even when only the
//! owner's instructions change between conversions.

use super::{SpanCtx, UnitCache};
use crate::exe::{LinkedCode, LinkedProcedureBody, LinkedUnitBodies, LinkedUnitPlan};
use crate::model::ParamSlotMirror;
use crate::s6::disassemble_rs;
use crate::span_text::SpanOrigin;
use crate::unit_text::{render_linked_procedures_with_relay, LinkedProcedureOptions};
use indexmap::IndexMap;

fn body(start: i64, body_start: i64, bytes: &[u8], far: bool, sub_sp: i64, return_bytes: i64) -> LinkedProcedureBody {
    let body_end = body_start + bytes.len() as i64;
    LinkedProcedureBody {
        start, body_start, body_end, end: body_end + 4, far, sub_sp, return_bytes,
        instructions: disassemble_rs(bytes, body_start, &Default::default()),
        needs_recovery: return_bytes != 0, special: None, stack_check: false,
    }
}

#[test]
fn row_argument_and_signed_byte_consumers_refine_a_child_slot() {
    // TPC 7.0 G+: Child(RowsA0[A0, 1]); Child passes Byte(A0) by
    // reference to its sibling and computes Abs(A0).
    let owner = body(0xdb, 0xde, &[
        0xc4, 0x7e, 12, 0x26, 0x8a, 5, 0x30, 0xe4, 0x8b, 0xf0, 0xd1, 0xe0, 1, 0xf0, 3, 0xf8,
        0x26, 0x8a, 0x45, 1, 0x50, 0x55, 0xe8, 0x89, 0xff,
    ], false, 0, 12);
    let child = body(0x80, 0x83, &[
        0x8d, 0x7e, 6, 0x16, 0x57, 0x8b, 0x7e, 4, 0x57, 0xe8, 0xb1, 0xff,
        0x80, 0x7e, 6, 0, 0x7d, 9, 0x8a, 0x46, 6, 0x98, 0x99, 0x31, 0xd0, 0x29, 0xd0,
    ], false, 0, 4);
    let arg = ParamSlotMirror {
        offset: 6, size: 2, is_var: false, typename: "Integer".into(), capacity: None,
        is_link: false, is_result: false,
    };
    let link = ParamSlotMirror { offset: 4, is_link: true, typename: "Word".into(), ..arg.clone() };
    let byte = ParamSlotMirror { size: 4, is_var: true, typename: "Byte".into(), ..arg.clone() };
    for variant in 0..4 {
        let mut ctx = SpanCtx::default();
        ctx.nested_owners.extend([(0x80, 0xdb), (0x40, 0xdb)]);
        ctx.params.insert(0x80, vec![arg.clone(), link.clone()]);
        ctx.params.insert(0x40, vec![byte.clone(), link.clone()]);
        ctx.params.insert(0xdb, vec![ParamSlotMirror { offset: 12, ..byte.clone() }]);
        let mut bodies = [child.clone(), owner.clone()];
        match variant {
            1 => ctx.params[&0x40][0].typename = "Word".into(),
            2 => bodies[0].instructions.extend(disassemble_rs(&[0x8b, 0x46, 6], 0xa0, &Default::default())),
            3 => bodies[1].instructions[8].raw = vec![0x51],
            _ => {}
        }
        crate::s1b::Engine::refine_row_parameters(&bodies, &mut ctx);
        assert_eq!(ctx.params[&0x80][0].typename, if variant == 0 { "ShortInt" } else { "Integer" });
    }
}

#[test]
fn nested_unit_uses_current_owner_declarations() {
    // The Outer/Inner convention of corpus/synthetic/large/A3.PAS.
    let plan = LinkedUnitPlan {
        code: LinkedCode { size: 0x31, spans: vec![(0x10, 0x1e), (0x20, 0x31)], chunks: vec![] },
        init: None, startup: None, starts: vec![0x10, 0x20], entries: [(0x20, "Outer".into())].into(),
        records: vec![], constants: Default::default(), run_ranges: vec![(0, 0x10), (0x1e, 0x20)],
        system: 1, helpers: Default::default(), relocations: Default::default(), bare: Default::default(), profile: Default::default(), coprocessor: false,
    };
    let slot = ParamSlotMirror {
        offset: 4, size: 2, is_var: false, typename: "Word".into(), capacity: None,
        is_link: false, is_result: false,
    };
    let slots = IndexMap::from([(0x10, vec![slot]), (0x20, vec![])]);
    let mut cache = UnitCache::default();
    for (begin, code, kind) in [
        (0x24, &[0xc7, 0x46, 0xfe, 1, 0, 0x55, 0xe8, 0xe3, 0xff][..], "word"),
        (0x25, &[0xc6, 0x46, 0xfe, 1, 0x55, 0xe8, 0xe3, 0xff][..], "byte"),
    ] {
        let bodies = LinkedUnitBodies {
            gplus: true,
            procedures: vec![
                body(0x10, 0x13, &[0x8b, 0x7e, 4, 0x36, 0xfe, 0x45, 0xfe], false, 0, 2),
                body(0x20, begin, code, true, 2, 0),
            ],
        };
        let text = render_linked_procedures_with_relay(&plan, bodies, SpanCtx::default(), LinkedProcedureOptions {
            data_paragraph: 2, slots: &slots, string_aliases: &Default::default(),
            recorded_lines: &Default::default(), line_tables: &Default::default(),
            renames: &Default::default(), comments: false, assembly: &Default::default(),
        }, SpanOrigin::LinkedUnit, None, None, Some(&mut cache)).unwrap();
        assert_eq!(text.unit_owners[&0x10], 0x20);
        assert_eq!(text.procedures[0].start, 0x10);
        assert!(text.procedures[0].header.is_empty());
        assert_eq!(cache.spans[&0x10].0.outer_frames[&0x10][&2], ("L2".into(), kind.into()));
    }
}

// CX store from tests/native_outer_word_copy.rs.
const COPY: &[u8] = b"\x8b\x0e\x7e\x00\x8a\x46\xfe\x98\x6b\xc0\x14\x8b\xd0\x8a\x46\xff\x98\x69\xc0\x9d\x01\x8b\x7e\x04\x36\x8b\x7d\x04\x03\xf8\x03\xfa\x36\x89\x8d\x2a\xdb";

#[test]
fn unit_copy_declares_only_used_views_in_the_grandparent() {
    let bodies = LinkedUnitBodies {
        gplus: true,
        procedures: vec![
            body(0, 4, COPY, false, 2, 2),
            body(64, 68, b"\x8b\x7e\x04\x36\xff\x45\xfe\x55\xe8\xb1\xff", false, 0, 2),
            body(96, 100, b"\x55\xe8\xd8\xff", true, 9086, 0),
        ],
    };
    let plan = LinkedUnitPlan {
        code: LinkedCode { size: 108, spans: vec![(0, 45), (64, 83), (96, 108)], chunks: vec![] },
        init: None, startup: None, starts: vec![0, 64, 96], entries: [(96, "Outer".into())].into(),
        records: vec![], constants: Default::default(), run_ranges: vec![(0, 0), (45, 64), (83, 96)],
        system: 1, helpers: Default::default(), relocations: Default::default(), bare: Default::default(), profile: Default::default(), coprocessor: false,
    };
    let slot = ParamSlotMirror {
        offset: 4, size: 2, is_var: false, typename: "Word".into(), capacity: None,
        is_link: false, is_result: false,
    };
    let slots = IndexMap::from([(0, vec![slot.clone()]), (64, vec![slot]), (96, vec![])]);
    let mut cache = UnitCache::default();
    for kind in ["word", "word", "byte"] {
        let mut ctx = SpanCtx::default();
        ctx.variables.insert(0x7e, ("Value".into(), kind.into()));
        let text = render_linked_procedures_with_relay(&plan, bodies.clone(), ctx, LinkedProcedureOptions {
            data_paragraph: 2, slots: &slots, string_aliases: &Default::default(),
            recorded_lines: &Default::default(), line_tables: &Default::default(),
            renames: &Default::default(), comments: false, assembly: &Default::default(),
        }, SpanOrigin::LinkedUnit, None, None, Some(&mut cache)).unwrap();
        assert_eq!(text.unit_owners[&0], 64);
        assert_eq!(text.unit_owners[&64], 96);
        let aliases = |p: &crate::unit_text::ProcedureText| p.locals.iter().filter(|l| l.2 == 0).count();
        assert_eq!(aliases(&text.procedures[0]), 0);
        assert_eq!(aliases(&text.procedures[1]), 0);
        assert_eq!(aliases(&text.procedures[2]), usize::from(kind == "word"));
        let child = text.procedures[0].statements.join(" ");
        assert_eq!(child.contains(".Rows[ShortInt(L1)].Cells[ShortInt(L2)].F0 := Value;"), kind == "word", "{child}");
    }
}

#[test]
fn unit_copy_requires_a_closed_span_and_correct_owner() {
    let address = &COPY[8..COPY.len() - 5];
    let code = [&COPY[4..8], &[0x48], address, b"\x36\x8b\x8d\x30\xdb", &COPY[4..]].concat();
    let insns = disassemble_rs(&code, 4, &Default::default());
    let mut evidence = crate::ancestor_arrays::Evidence::default();
    evidence.observe(&insns, 2);
    let mut locals = vec![("Frame".into(), "array[0..9085] of Byte".into(), 9086)];
    let mut ctx = SpanCtx { g_plus: true, spans: vec![0, 128, 160], body_start: 4, ..Default::default() };
    ctx.slots.push(ParamSlotMirror {
        offset: 4, size: 2, is_var: false, typename: "Word".into(), capacity: None,
        is_link: true, is_result: false,
    });
    ctx.frame_locals.insert(1, ("I".into(), "byte".into()));
    ctx.frame_locals.insert(2, ("J".into(), "shortint".into()));
    ctx.unit_arrays.insert(160, evidence.declare(&mut locals, 9086));
    ctx.nested_owners.insert(0, 128);
    let mut e = crate::s1b::Engine::new(insns, ctx, false);
    assert!(e.unit_array_copy(0).is_none());
    e.ctx.nested_owners.insert(128, 160);
    let label = e.insns[13].addr;
    e.label_addrs.insert(label);
    assert!(e.unit_array_copy(0).is_none());
    assert!(e.consumed.is_empty() && e.found.array_refs.is_empty());
    e.label_addrs.remove(&label);
    assert_eq!(e.unit_array_copy(0), Some(25));
    let line = e.found.flats[&4].1.join(" ");
    assert!(line.contains(".Cells[J].F0 :=") && line.contains(".Cells[J - 1].F6;"), "{line}");
}
