#![cfg(not(feature = "python"))]

use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;

fn scan(bytes: &[u8]) -> Engine {
    let mut ctx = SpanCtx { g_plus: true, body_end: bytes.len() as i64, ..Default::default() };
    ctx.frame_locals.insert(1, ("Key".into(), "byte".into()));
    ctx.variables.insert(8, ("Flag".into(), "byte".into()));
    Engine::new(disassemble_rs(bytes, 0, &Default::default()), ctx, false)
}

// TPC 7.0 G+, DIGIWARR:0BA6. The first set's miss continues at
// another selector; only the second set's hits test the flag.
#[test]
fn shared_body_with_guarded_alternative() {
    let mut e = scan(&[
        0x8a, 0x46, 255, 0x3c, 64, 0x74, 34, 0x3c, 67, 0x72, 8,
        0x3c, 68, 0x76, 26, 0x3c, 117, 0x74, 22,
        0x8a, 0x46, 255, 0x3c, 59, 0x74, 8, 0x3c, 62, 0x74, 4, 0x3c, 66, 0x75, 8,
        0x80, 0x3e, 8, 0, 0, 0x75, 1, 0x90,
    ]);
    assert!(matches!(e.attempt_range_test(0), RowVerdict::Commit(18)));
    assert_eq!(e.found.conds[&0], (42,
        "  if (Key in [64, 67..68, 117]) or ((Key in [59, 62, 66]) and (Flag = 0)) then".into(), 41));
}

#[test]
fn excluded_range_shares_the_fallthrough_body() {
    let mut code = [0xa0, 8, 0, 0x3c, 7, 0x72, 4, 0x3c, 8, 0x76, 1, 0x90];
    let mut e = scan(&code);
    assert_eq!(e.attempt_range_test(0), RowVerdict::Commit(5));
    assert_eq!(e.found.conds[&0].1, "  if not (Flag in [7..8]) then");
    let mut signed = scan(&code);
    signed.ctx.variables.get_mut(&8).unwrap().1 = "shortint".into();
    assert_eq!(signed.attempt_range_test(0), RowVerdict::Commit(5));
    assert_eq!(signed.found.conds[&0].1, "  if not (Byte(Flag) in [7..8]) then");
    code[6] = 3;
    assert_eq!(scan(&code).attempt_range_test(0), RowVerdict::Next);
}

// TPD0176:10C7 comparison tail with forward near escapes.
#[test]
fn near_misses_must_agree() {
    let mut code = vec![
        0x8a, 0x46, 255, 0x3c, 0, 0x74, 18, 0x3c, 5, 0x73, 3, 0xe9, 141, 0,
        0x3c, 7, 0x76, 7, 0x3c, 14, 0x74, 3, 0xe9, 130, 0,
    ];
    code.resize(155, 0x90);
    let mut e = scan(&code);
    assert!(matches!(e.attempt_range_test(0), RowVerdict::Commit(11)));
    assert_eq!(e.found.conds[&0], (155, "  if Key in [0, 5..7, 14] then".into(), 25));
    code[12] -= 1;
    assert!(matches!(scan(&code).attempt_range_test(0), RowVerdict::Next));
}

#[test]
fn repeated_hits_exclude_case_arms_latches_and_singletons() {
    let code = [
        0x8a, 0x46, 255, 0x3c, 13, 0x74, 8, 0x3c, 27, 0x74, 4, 0x3c, 78, 0x75, 1, 0x90,
    ];
    let mut e = scan(&code);
    assert!(matches!(e.attempt_range_test(0), RowVerdict::Commit(7)));
    assert_eq!(e.found.conds[&0].1, "  if Key in [13, 27, 78] then");
    for (index, value) in [(6, 9), (14, 241), (8, 14)] {
        let mut bad = code;
        bad[index] = value;
        let mut e = scan(&bad);
        assert!(matches!(e.attempt_range_test(0), RowVerdict::Next));
        assert!(e.consumed.is_empty());
    }
    let mut single = scan(&[0x8a, 0x46, 255, 0x3c, 13, 0x75, 1, 0x90]);
    assert!(matches!(single.attempt_range_test(0), RowVerdict::Next));
    let mut external = code.to_vec();
    external.extend([0xeb, 245]); // External branch to the second comparison.
    assert!(matches!(scan(&external).attempt_range_test(0), RowVerdict::Next));
}
