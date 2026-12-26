#![cfg(not(feature = "python"))]

use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;
use tpdecomp_rs::frame_layout::{partition_locals, trim_local_declarations, FrameEvidence};

// TPC 7.0 G+ bounded copies, rebased to two independent frame slots.
fn copies() -> Engine {
    let code = [
        0xbf, 0x40, 0, 0x0e, 0x57, 0x8d, 0x7e, 0xe6, 0x16, 0x57,
        0x6a, 25, 0x9a, 0x80, 0, 0x10, 0,
        0xbf, 0x44, 0, 0x0e, 0x57, 0x8d, 0xbe, 0xe6, 0xfe, 0x16, 0x57,
        0x68, 0xff, 0, 0x9a, 0x80, 0, 0x10, 0,
    ];
    let mut ctx = SpanCtx {
        body_end: code.len() as i64,
        g_plus: true,
        rtl_safe: true,
        ..Default::default()
    };
    ctx.frame_locals.insert(26, ("Title".into(), "string".into()));
    ctx.frame_caps.insert(26, 25);
    ctx.frame_locals.insert(282, ("Line".into(), "string".into()));
    ctx.record_text.insert(0x40, b"abc".to_vec());
    ctx.record_text.insert(0x44, b"end ".to_vec());
    ctx.helpers.insert(0x80, tpdecomp_rs::model::HelperMirror {
        name: "str_insert".into(), pops: 10, framed: false, note: String::new(),
    });
    Engine::new(disassemble_rs(&code, 0, &Default::default()), ctx, false)
}

#[test]
fn immediate_capacities_keep_literal_order_and_spaces() {
    let mut engine = copies();
    assert!(matches!(engine.step("lea_assign", 0), RowVerdict::Commit(8)));
    assert!(matches!(engine.step("lea_assign", 8), RowVerdict::Commit(16)));
    assert_eq!(engine.found.flats[&0], (17, vec!["  Title := 'abc';".into()]));
    assert_eq!(engine.found.flats[&17], (36, vec!["  Line := 'end ';".into()]));
    assert_eq!(engine.found.order, [0x40, 0x44]);
}

#[test]
fn require_matching_local_bound_and_private_gplus_sequence() {
    let mut wrong = copies();
    wrong.ctx.frame_caps.insert(26, 24);
    let mut indexed = copies();
    indexed.insns[3].raw[1] = 0x7a; // [bp+si+disp8]
    let mut outer = copies();
    outer.insns[3].raw[1] = 0x7f; // [bx+disp8]
    let mut entered = copies();
    entered.jumpers.insert(5, vec![17]);
    let mut legacy = copies();
    legacy.ctx.g_plus = false;
    let mut param = copies();
    param.ctx.param_temps.insert(26, "A0".into());
    for mut engine in [wrong, indexed, outer, entered, legacy, param] {
        assert!(matches!(engine.step("lea_assign", 0), RowVerdict::Next));
        assert!(engine.found.order.is_empty());
        assert!(engine.consumed.is_empty());
    }
}

#[test]
fn bounded_copy_outweighs_a_byte_passed_by_address() {
    let code = [
        0xbf, 0x40, 0, 0x0e, 0x57, 0x8d, 0xbe, 0xfc, 0xfe, 0x16, 0x57,
        0x6a, 25, 0x9a, 0x80, 0, 0x10, 0,
        0x8d, 0xbe, 0xf8, 0xfe, 0x16, 0x57, 0x8a, 0x86, 0xf8, 0xfe,
    ];
    let body = disassemble_rs(&code, 0, &Default::default());
    let evidence = FrameEvidence {
        caps: [(260, 25)].into(),
        arguments: [264].into(),
        ..Default::default()
    };
    let (decls, names) = partition_locals(&body, 264, 0, &evidence).unwrap();
    assert!(decls.contains(&("L260".into(), "string[25]".into(), 26)));
    assert_eq!(names[&264].1, "byte");
    assert_eq!(decls.iter().map(|d| d.2).sum::<i64>(), 264);
    let (_, names) = partition_locals(&body, 264, 256, &evidence).unwrap();
    assert!(!names.contains_key(&260));
}

#[test]
fn array_and_expression_workspace_own_their_slots() {
    let mut engine = copies();
    let mut evidence = FrameEvidence {
        caps: [(26, 25)].into(),
        arrays: [((52, 26), 2)].into(),
        ..Default::default()
    };
    let body = &engine.insns[..8];
    let (_, names) = partition_locals(body, 52, 0, &evidence).unwrap();
    assert!(names[&52].1.starts_with("array:"));
    assert!(!names.contains_key(&26));
    evidence.arrays.clear();
    let (mut declarations, names) = partition_locals(body, 256, 0, &evidence).unwrap();
    engine.ctx.frame_locals = names;
    engine.ctx.frame_ws = vec![1];
    engine.ctx.sub_sp = 256;
    assert_eq!(trim_local_declarations(
        body, &engine.ctx, &engine.found, &["  L26 := 'abc';".into()],
        0, &mut declarations, true, &evidence,
    ), Err("temps"));
}
