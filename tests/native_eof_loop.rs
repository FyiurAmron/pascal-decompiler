#![cfg(not(feature = "python"))]

use tpdecomp_rs::model::HelperMirror;
use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;

// TPC 7.01: while not Eof(F) do begin ReadLn(F,S); ... end;
// Four WriteLn(G,S) statements force the distant exit. Close(G) follows.
fn example() -> Engine {
    let mut code = vec![
        0x8d, 0xbe, 0, 0xff, 0x16, 0x57, 0x9a, 0xab, 6, 16, 0, 0x9a, 0x91, 2, 16, 0,
        8, 0xc0, 0x74, 3, 0xe9, 0x9a, 0,
        0x8d, 0xbe, 0, 0xff, 0x16, 0x57, 0x8d, 0xbe, 0, 0xfd, 0x16, 0x57,
        0xb8, 0xff, 0, 0x50, 0x9a, 0x35, 6, 16, 0, 0x9a, 0x9d, 5, 16, 0, 0x9a, 0x91, 2, 16, 0,
    ];
    for _ in 0..4 {
        code.extend([
            0x8d, 0xbe, 0, 0xfe, 0x16, 0x57, 0x8d, 0xbe, 0, 0xfd, 0x16, 0x57,
            0x31, 0xc0, 0x50, 0x9a, 0x70, 6, 16, 0, 0x9a, 0xdd, 5, 16, 0, 0x9a, 0x91, 2, 16, 0,
        ]);
    }
    code.extend([
        0xe9, 0x4f, 0xff,
        0x8d, 0xbe, 0, 0xfe, 0x16, 0x57, 0x9a, 0xbe, 3, 16, 0, 0x9a, 0x91, 2, 16, 0,
    ]);
    let mut ctx = SpanCtx {
        system_seg: Some(16), rtl_safe: true, body_end: code.len() as i64,
        ..Default::default()
    };
    ctx.frame_locals.insert(256, ("F".into(), "text".into()));
    for (offset, name, pops) in [(0x6ab, "eof", 4), (0x291, "io_check", 0)] {
        ctx.helpers.insert(offset, HelperMirror {
            name: name.into(), pops, framed: false, note: String::new(),
        });
    }
    Engine::new(disassemble_rs(&code, 0, &Default::default()), ctx, false)
}

#[test]
fn distant_eof_loop_ends_before_close() {
    let mut e = example();
    assert!(matches!(e.attempt_eof_goto(0), RowVerdict::Commit(8)));
    assert_eq!(e.found.conds[&0], (177, "  while not Eof(F) do".to_string(), 23));
    assert!(e.found.dropped.contains(&e.by_addr[&174]));
    assert!(!e.consumed.contains(&e.by_addr[&177]));
    assert!(e.found.gotos.is_empty());
}

#[test]
fn external_entry_keeps_the_eof_goto() {
    let mut e = example();
    e.jumpers.entry(54).or_default().push(177);
    assert!(matches!(e.attempt_eof_goto(0), RowVerdict::Commit(8)));
    assert!(e.found.conds.is_empty());
    assert_eq!(e.found.gotos[&0].0, 177);
    assert!(e.found.dropped.is_empty());
}
