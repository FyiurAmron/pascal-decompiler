use crate::frame_layout::{partition_locals, trim_local_declarations, FrameEvidence};
use crate::s1b::{Engine, RowVerdict, SpanCtx};

// Static TPC 7.0 {$G+,S-}, two Byte counters and a ShortInt global:
// for I := 0 to Byte(B) do for J := 0 to Byte(B) do Inc(X)
const NESTED: &[u8] = &[
    0xa0, 0x50, 0, 0x88, 0x46, 0xfd, 0xb0, 0, 0x3a, 0x46, 0xfd, 0x77, 0x31,
    0x88, 0x46, 0xff, 0xeb, 3, 0xfe, 0x46, 0xff,
    0xa0, 0x50, 0, 0x88, 0x46, 0xfc, 0xb0, 0, 0x3a, 0x46, 0xfc, 0x77, 0x14,
    0x88, 0x46, 0xfe, 0xeb, 3, 0xfe, 0x46, 0xfe, 0xfe, 6, 0x51, 0,
    0x8a, 0x46, 0xfe, 0x3a, 0x46, 0xfc, 0x75, 0xf1,
    0x8a, 0x46, 0xff, 0x3a, 0x46, 0xfd, 0x75, 0xd4,
];

fn scan(code: &[u8]) -> Engine {
    let insns = crate::s6::disassemble_rs(code, 0, &Default::default());
    let mut ctx = SpanCtx::default();
    ctx.body_end = code.len() as i64;
    ctx.allow_for = true;
    ctx.g_plus = true;
    ctx.sub_sp = 4;
    ctx.frame_ws = vec![0];
    ctx.frame_locals = partition_locals(&insns, 4, 0, &FrameEvidence::default()).unwrap().1;
    ctx.variables.insert(0x50, ("B".into(), "shortint".into()));
    ctx.variables.insert(0x51, ("X".into(), "byte".into()));
    Engine::new(insns, ctx, false)
}

#[test]
fn wide_displacements_distinguish_raw_byte_adjusted_byte_and_word_slots() {
    // Length and local-bound loops can have the same Byte counter type
    // as a loop whose row already records the physical slot depth.
    for depth in [258_i16, 515, 2853] {
        let [lo, hi] = (-depth).to_le_bytes();
        for (opcode, recorded, span) in [(0x3a, depth, 1), (0x3a, depth + 1, 2), (0x3b, depth, 2)] {
            let load = if opcode == 0x3a { 0x8a } else { 0x8b };
            let code = [load, 0x46, 0xfe, opcode, 0x86, lo, hi];
            let body = crate::s6::disassemble_rs(&code, 0, &Default::default());
            assert_eq!(crate::frame_layout::saved_bound_span(&body, 0, i64::from(recorded)), span);
        }
    }
}

#[test]
fn legacy_byte_row_trims_the_adjusted_bound_depth() {
    // Isolate the inner loop: the counter is at depth 2, the saved
    // bound at 4. The legacy row reports depth 5 for word bookkeeping.
    for g_plus in [false, true] {
        let mut e = scan(&NESTED[21..54]);
        e.ctx.g_plus = g_plus;
        e.ctx.variables.get_mut(&0x50).unwrap().1 = "string".into();
        assert_eq!(e.attempt_for_byte(0), RowVerdict::Commit(8));
        assert_eq!(e.found.fors[&0].3, "  for L2 := 0 to Length(B) do");
        assert_eq!(e.found.fors[&0].6, Some(5));
        let mut decls = vec![];
        trim_local_declarations(&e.insns, &e.ctx, &e.found, &[], 0, &mut decls, true,
            &FrameEvidence::default()).unwrap();
        assert_eq!(decls.iter().map(|d| d.2).sum::<i64>(), 3);
        assert!(!decls.iter().any(|d| d.0 == "L4"));
    }
}

#[test]
fn completed_statement_can_skip_to_the_next_bound_load() {
    let code = [&[0x74, 2, 0x90, 0x90][..], NESTED].concat();
    let mut e = scan(&code);
    assert_eq!(e.attempt_for_local(3), RowVerdict::Next);
    e.found.flats.insert(0, (4, vec!["  if Ready then Run;".into()]));
    e.consumed.extend(0..3);
    assert_eq!(e.attempt_for_local(3), RowVerdict::Commit(11));
    assert_eq!(e.attempt_for_local(11), RowVerdict::Commit(19));
    let mut e = scan(&code);
    e.found.conds.insert(0, (4, "  if Ready then".into(), 2));
    e.consumed.insert(0);
    assert_eq!(e.attempt_for_local(3), RowVerdict::Commit(11));
}

#[test]
fn nested_bounds_trim_one_byte_each_and_leave_the_body() {
    let mut e = scan(NESTED);
    assert_eq!(e.attempt_for_local(0), RowVerdict::Commit(8));
    assert_eq!(e.attempt_for_local(8), RowVerdict::Commit(16));
    assert_eq!(e.found.fors[&0].3, "  for L1 := 0 to Byte(B) do");
    assert_eq!(e.found.fors[&21].3, "  for L2 := 0 to Byte(B) do");
    assert!(!e.consumed.contains(&16));
    let mut decls = vec![];
    trim_local_declarations(&e.insns, &e.ctx, &e.found, &[], 0, &mut decls, true,
        &FrameEvidence::default()).unwrap();
    assert_eq!(decls.iter().map(|d| d.0.as_str()).collect::<Vec<_>>(), ["L1", "L2"]);
    assert!(trim_local_declarations(&e.insns, &e.ctx, &e.found, &["Inc(L3);".into()],
        0, &mut decls, true, &FrameEvidence::default()).is_err());
}

#[test]
fn signed_control_keeps_byte_declaration_and_odd_bound_alignment() {
    // Static TPC 7.0: two local Bytes, for ShortInt(I) := 1 to ShortInt(X) do X := I
    let e = scan(&[
        0xa0, 0x51, 0, 0x88, 0x46, 0xfd, 0xb0, 1, 0x3a, 0x46, 0xfd, 0x7f, 0x16,
        0x88, 0x46, 0xff, 0xeb, 3, 0xfe, 0x46, 0xff, 0x8a, 0x46, 0xff, 0xa2, 0x51, 0,
        0x8a, 0x46, 0xff, 0x3a, 0x46, 0xfd, 0x75, 0xef,
    ]);
    let (e, ok) = crate::s1b_drive::linked_shapes(e.insns, e.ctx, Default::default());
    assert!(ok);
    assert_eq!(e.found.fors[&0].3, "  for ShortInt(L1) := 1 to ShortInt(X) do");
    assert!(!e.found.fors[&0].5);
}

#[test]
fn reject_external_body_entry_wrong_latch_and_bound_alias() {
    let mut e = scan(NESTED);
    e.jumpers.get_mut(&21).unwrap().push(70);
    assert_eq!(e.attempt_for_local(0), RowVerdict::Next);
    let mut code = NESTED.to_vec();
    code[NESTED.len() - 3] = 0xfc;
    assert_eq!(scan(&code).attempt_for_local(0), RowVerdict::Next);
    let mut alias = NESTED.to_vec();
    alias[26] = 0xfd;
    assert_eq!(scan(&alias).attempt_for_local(0), RowVerdict::Next);
}

#[test]
fn guarded_arm_keeps_both_jumps_and_rejects_a_misaligned_skip() {
    let mut code = vec![0x74, 3, 0xe9, NESTED.len() as u8 + 3, 0];
    code.extend_from_slice(NESTED);
    code.extend_from_slice(&[0xe9, 0x90, 0, 0x90]);
    let mut e = scan(&code);
    assert_eq!(e.attempt_for_local(2), RowVerdict::Commit(10));
    assert!(!e.consumed.contains(&0) && !e.consumed.contains(&1));
    assert!(!e.consumed.contains(&(e.insns.len() as i64 - 2)));
    code[3] -= 1;
    assert_eq!(scan(&code).attempt_for_local(2), RowVerdict::Next);
}
