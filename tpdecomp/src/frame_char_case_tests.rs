use crate::s1b::{Engine, RowVerdict, SpanCtx};

#[test]
fn outer_arm_can_enter_local_byte_case_only_at_reload() {
    // TPC 7.0: the outer JE skips a near miss jump. The empty
    // first arm and the second arm both jump over a long else.
    let mut code = b"\x3c\x01\x74\x03\xe9\x9e\x00\
                     \x8a\x46\xfe\x3c\x03\x75\x03\xe9\x91\x00\
                     \x3c\x04\x75\x06\xfe\x46\xff\xe9\x87\x00".to_vec();
    code.extend_from_slice(&[0xfe, 0x4e, 0xff].repeat(45));
    code.extend_from_slice(b"\xe9\x00\x00\xc3");
    let mut ctx = SpanCtx::default();
    ctx.g_plus = true;
    ctx.body_end = code.len() as i64;
    ctx.frame_locals.insert(2, ("B".into(), "byte".into()));
    let mut engine = Engine::new(crate::s6::disassemble_rs(&code, 0, &Default::default()), ctx, false);
    engine.jumpers.entry(10).or_default().push(2);
    assert_eq!(engine.attempt_case(3), RowVerdict::Next);
    assert!(engine.consumed.is_empty());
    engine.jumpers.remove(&10);
    assert_eq!(engine.attempt_case(3), RowVerdict::Commit(4));
    let case = &engine.found.cases[&7];
    assert_eq!(case.2, "  case B of");
    assert_eq!(case.3[0], (10, 14, 14, Some(14), "3".into()));
    assert_eq!((case.1, case.4), (162, Some(27)));
}

// TPC 7.0 and 7.01: case Ch of 'r': if B = 1 then begin
//   Inc(B) {32 times} end else Dec(B) end; Inc(B)
fn sample() -> Engine {
    let mut code = b"\x8a\x86\xff\xfe\x3c\x72\x74\x03\xe9\x90\x00\
                     \x80\xbe\xfe\xfe\x01\x74\x03\xe9\x82\x00".to_vec();
    code.extend_from_slice(&[0xfe, 0x86, 0xfe, 0xfe].repeat(32));
    code.extend_from_slice(b"\xeb\x04\xfe\x8e\xfe\xfe\xfe\x86\xfe\xfe");
    let mut ctx = SpanCtx::default();
    ctx.body_end = code.len() as i64;
    ctx.frame_locals.insert(257, ("Ch".into(), "char".into()));
    ctx.frame_locals.insert(258, ("B".into(), "byte".into()));
    Engine::new(crate::s6::disassemble_rs(&code, 0, &Default::default()), ctx, false)
}

#[test]
fn char_arm_contains_byte_else() {
    let mut engine = sample();
    assert!(matches!(engine.attempt_case(0), RowVerdict::Commit(4)));
    let case = &engine.found.cases[&0];
    assert_eq!(case.2, "  case Ch of");
    assert_eq!(case.3[0], (4, 11, 155, None, "'r'".into()));
    assert!(matches!(engine.attempt_local_if(4), RowVerdict::Commit(7)));
    assert_eq!(engine.found.conds[&11], (155, "  if B = 1 then".into(), 21));
    assert_eq!(engine.found.elses[&11], (151, 155, 149));
    assert!(engine.consumed.contains(&39));
}

#[test]
fn reject_shared_else_or_untyped_selector() {
    let mut engine = sample();
    engine.ctx.frame_locals.swap_remove(&257);
    assert!(engine.frame_byte_case(0).is_none());
    let mut engine = sample();
    assert!(engine.frame_byte_case(0).is_some());
    engine.jumpers.get_mut(&151).unwrap().push(27);
    assert!(engine.case_byte_else(4, "B", 1).is_none());
    assert!(!engine.consumed.contains(&39));
}
