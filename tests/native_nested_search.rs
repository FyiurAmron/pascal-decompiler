#![cfg(not(feature = "python"))]

use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;

// TPC 7.01: for I := 1 to 300 do begin ...; if I <> 0 then begin
//   for J := 1 to 30 do if T[J].K = I then begin S := T[J].S; Break end;
//   Break end end; S := '';
fn search() -> Engine {
    let mut code = vec![0xc7, 0x86, 0xfe, 0xfe, 1, 0, 0xeb, 4, 0xff, 0x86, 0xfe, 0xfe];
    code.extend([0xff, 6, 0xb5, 0].repeat(16));
    code.extend([
        0x83, 0xbe, 0xfe, 0xfe, 0, 0x74, 0x48,
        0xc7, 0x86, 0xfc, 0xfe, 1, 0, 0xeb, 4, 0xff, 0x86, 0xfc, 0xfe,
        0xb8, 0x68, 0, 0xf7, 0xa6, 0xfc, 0xfe, 0x8b, 0xf8, 0x8b, 0x85, 0x4d, 0,
        0x3b, 0x86, 0xfe, 0xfe, 0x75, 0x20, 0xb8, 0x68, 0, 0xf7, 0xa6, 0xfc, 0xfe,
        0x8b, 0xf8, 0x81, 0xc7, 0xe8, 0xff, 0x1e, 0x57, 0x8d, 0xbe, 0, 0xff, 0x16, 0x57,
        0xb8, 0xff, 0, 0x50, 0x9a, 0xb3, 4, 0x0e, 0, 0xeb, 7,
        0x83, 0xbe, 0xfc, 0xfe, 30, 0x75, 0xc2, 0xeb, 11,
        0x81, 0xbe, 0xfe, 0xfe, 0x2c, 1, 0x74, 3, 0xe9, 0x62, 0xff, 0xc6, 0x86, 0, 0xff, 0,
    ]);
    let mut ctx = SpanCtx { body_end: code.len() as i64, allow_for: true, ..Default::default() };
    ctx.frame_locals.insert(260, ("J".into(), "word".into()));
    Engine::new(disassemble_rs(&code, 0, &Default::default()), ctx, false)
}

#[test]
fn nested_search_keeps_the_two_transfers_separate() {
    for structured in [false, true] {
        let mut e = search();
        if structured {
            e.found.fors.insert(0, (12, 155, 166, "  for I := 1 to 300 do".into(), Some(258), false, None));
        }
        let pos = e.by_addr[&83];
        assert!(matches!(e.attempt_for_local(pos), RowVerdict::Commit(_)));
        assert_eq!(e.found.fors[&83].3, "  for J := 1 to 30 do");
        assert_eq!(e.found.flats[&144].1[0], "  Break;");
        if structured {
            assert_eq!(e.found.flats[&153].1[0], "  Break;");
        } else {
            assert_eq!(e.found.gotos[&153].0, 166);
        }
    }
}

#[test]
fn nested_search_declines_a_different_success_target() {
    let mut e = search();
    let hit = e.by_addr[&144] as usize;
    e.insns[hit].branch_target = Some(166);
    let pos = e.by_addr[&83];
    assert!(matches!(e.attempt_for_local(pos), RowVerdict::Next));
    assert!(e.consumed.is_empty());
}
