#![cfg(not(feature = "python"))]

use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;

// TPC 7.01: Again: for Integer(I) := L to H do ...;
// if B <> 0 then begin L := 45; H := 45; B := 0; goto Again end;
fn search() -> Engine {
    let mut code = vec![
        0x8b, 0x86, 0xfa, 0xfe, 0x89, 0x86, 0xf6, 0xfe,
        0x8b, 0x86, 0xfc, 0xfe, 0x3b, 0x86, 0xf6, 0xfe, 0x7e, 3, 0xe9, 0xff, 0,
        0x89, 0x86, 0xfe, 0xfe, 0xeb, 4, 0xff, 0x86, 0xfe, 0xfe,
    ];
    code.resize(263, 0x90); // eight WriteLn calls replaced by equal-length padding
    code.extend([
        0x8b, 0x86, 0xfe, 0xfe, 0x3b, 0x86, 0xf6, 0xfe, 0x74, 3, 0xe9, 7, 0xff,
        0x80, 0xbe, 0xf9, 0xfe, 0, 0x74, 20,
        0xc7, 0x86, 0xfc, 0xfe, 45, 0, 0xc7, 0x86, 0xfa, 0xfe, 45, 0,
        0xc6, 0x86, 0xf9, 0xfe, 0, 0xe9, 0xd1, 0xfe, 0xc7, 0x86, 0xfe, 0xfe, 201, 0,
    ]);
    let mut ctx = SpanCtx {
        allow_for: true, sub_sp: 266, body_end: code.len() as i64, ..Default::default()
    };
    for (depth, name) in [(258, "I"), (260, "L"), (262, "H")] {
        ctx.frame_locals.insert(depth, (name.into(), "word".into()));
    }
    ctx.frame_locals.insert(263, ("B".into(), "byte".into()));
    Engine::new(disassemble_rs(&code, 0, &Default::default()), ctx, false)
}

#[test]
fn retry_requires_a_recovered_loop_header() {
    let mut e = search();
    let guard = e.by_addr[&276];
    assert!(matches!(e.attempt_local_if(guard), RowVerdict::Next));
    assert!(matches!(e.attempt_for_local(0), RowVerdict::Commit(9)));
    assert!(matches!(e.attempt_local_if(guard), RowVerdict::Commit(n) if n == guard + 2));
    assert_eq!(e.found.conds[&276], (303, "  if B <> 0 then".into(), 283));
    let back = e.by_addr[&300];
    assert!(matches!(e.attempt_bare_goto(back), RowVerdict::Commit(_)));
    assert_eq!(e.found.gotos[&300].0, 0);
}
