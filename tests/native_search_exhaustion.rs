#![cfg(not(feature = "python"))]

use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;

// TPC 7.01: for I := 1 to 20 do begin {32 Inc(G) calls}
//   if G = 0 then goto Found end;
// goto Done; Found: {47 Inc(G) calls} G := G + 1; Done: G := 0;
// Seed the already recovered loop and match, leaving only goto Done.
fn search() -> Engine {
    let mut code = vec![0xc7, 0x86, 0xfe, 0xfe, 1, 0, 0xeb, 4, 0xff, 0x86, 0xfe, 0xfe];
    code.extend([0xff, 6, 0x50, 0].repeat(32));
    code.extend([
        0x83, 0x3e, 0x50, 0, 0, 0x75, 2, 0xeb, 13,
        0x83, 0xbe, 0xfe, 0xfe, 20, 0x74, 3, 0xe9, 0x69, 0xff,
        0xe9, 0xc3, 0,
    ]);
    code.extend([0xff, 6, 0x50, 0].repeat(47));
    code.extend([0xa1, 0x50, 0, 0x40, 0xa3, 0x50, 0, 0x31, 0xc0, 0xa3, 0x50, 0]);
    let ctx = SpanCtx { body_end: code.len() as i64, ..Default::default() };
    let mut e = Engine::new(disassemble_rs(&code, 0, &Default::default()), ctx, false);
    e.found.fors.insert(0, (12, 149, 159, "  for I := 1 to 20 do".into(), Some(258), false, None));
    e.found.gotos.insert(140, (162, "  if G = 0 then goto L00A2;".into(), 149));
    e.consumed.extend(0..e.by_addr[&159]);
    e
}

#[test]
fn exhaustion_skips_the_independently_entered_match() {
    let mut e = search();
    let pos = e.by_addr[&159];
    assert!(matches!(e.attempt_bare_goto(pos), RowVerdict::Commit(stop) if stop == pos + 1));
    assert_eq!(e.found.gotos[&159], (357, "  goto L0165;".into(), 162));
    assert_eq!(e.found.gotos[&140].0, 162);
    assert!(!e.consumed.contains(&e.by_addr[&162]));
}

#[test]
fn exhaustion_requires_loop_and_success_path() {
    let mut e = search();
    let pos = e.by_addr[&159];
    e.found.gotos.clear();
    assert!(matches!(e.attempt_bare_goto(pos), RowVerdict::Next));
    let mut e = search();
    e.found.fors.clear();
    assert!(matches!(e.attempt_bare_goto(pos), RowVerdict::Next));
}
