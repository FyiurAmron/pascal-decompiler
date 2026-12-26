#![cfg(not(feature = "python"))]

use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;

// TPC 7.01: `if Status = 0 then T := Concat(T,S[I]) else goto Done`
// just before `until I = 6; Done:`. Use a short Inc in place of Concat.
const CODE: [u8; 30] = [
    0xff, 0x86, 0xf4, 0xfe,       // Inc(I)
    0x83, 0x3e, 0x50, 0, 0,       // cmp Status,0
    0x75, 6,                      // jne otherwise
    0xfe, 6, 0x52, 0,             // Inc(B)
    0xeb, 2, 0xeb, 7,             // skip the exit / skip the test
    0x83, 0xbe, 0xf4, 0xfe, 6,    // cmp I,6
    0x75, 0xe6,                   // jne top
    0xfe, 6, 0x53, 0,             // Inc(C)
];

fn scan(code: &[u8]) -> Engine {
    let ctx = SpanCtx {
        body_end: code.len() as i64,
        variables: [(80, ("Status".into(), "integer".into()))].into(),
        frame_locals: [(268, ("I".into(), "word".into()))].into(),
        ..SpanCtx::default()
    };
    Engine::new(disassemble_rs(code, 0, &Default::default()), ctx, false)
}

#[test]
fn success_skips_only_the_exit() {
    let mut e = scan(&CODE);
    assert!(matches!(e.attempt_num_if(1), RowVerdict::Commit(3)));
    assert_eq!(e.found.conds[&4], (19, "  if Status = 0 then".into(), 11));
    assert_eq!(e.found.elses[&4], (17, 19, 15));
    assert_eq!(e.found.gotos[&17], (26, "  goto L001A;".into(), 19));
    assert!(matches!(e.attempt_local_repeat(6), RowVerdict::Commit(8)));
    assert_eq!(e.found.repeats[&19], (0, 26, "  until I = 6;".into()));
}

#[test]
fn require_exact_exit_and_private_test() {
    let mut code = CODE;
    code[18] = 5; // Lands on JNE rather than past it.
    assert!(matches!(scan(&code).attempt_num_if(1), RowVerdict::Next));
    let mut code = CODE.to_vec();
    code.extend([0xeb, 0xf3]); // External branch to the counter comparison.
    assert!(matches!(scan(&code).attempt_num_if(1), RowVerdict::Next));
}
