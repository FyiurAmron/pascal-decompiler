#![cfg(not(feature = "python"))]

use tpdecomp_rs::s1b::{Engine, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;

// TPC 7.01, OTCHLAN:6667: the successful arm resets the counter
// before leaving the search. Use a smaller body and a different slot.
fn search(reset: u8, outside_entry: bool) -> Engine {
    let mut code = vec![0xc6, 0x46, 0xff, 1];
    code.resize(140, 0x90);
    code.extend([
        0xc6, 0x86, 0xfe, 0xfe, 1, 0xeb, 4, 0xfe, 0x86, 0xfe, 0xfe,
        0x80, 0x7e, 0xff, 0, 0x75, 8,
        0xc6, 0x86, 0xfe, 0xfe, reset, 0xe9, 0x5b, 0xff,
        0x80, 0xbe, 0xfe, 0xfe, 9, 0x75, 0xe7,
    ]);
    if outside_entry {
        code.extend([0xeb, 0xe9]); // enter the body at 151
    }
    let mut ctx = SpanCtx { body_end: code.len() as i64, allow_for: true, ..Default::default() };
    ctx.frame_locals.insert(1, ("Flag".into(), "byte".into()));
    ctx.frame_locals.insert(258, ("I".into(), "byte".into()));
    Engine::new(disassemble_rs(&code, 0, &Default::default()), ctx, false)
}

#[test]
fn byte_search_retains_reset_and_escape() {
    let mut e = search(0, false);
    assert!(tpdecomp_rs::s1b_drive::shapes(&mut e, false));
    let row = &e.found.fors[&140];
    assert_eq!((row.0, row.1, row.2), (151, 165, 172));
    assert_eq!(row.3, "  for I := 1 to 9 do");
    assert_eq!(e.found.flats[&157].1, ["  I := 0;"]);
    assert_eq!(e.found.gotos[&162].0, 0);
}

#[test]
fn byte_search_rejects_another_store_or_external_entry() {
    for mut e in [search(1, false), search(0, true)] {
        assert!(tpdecomp_rs::s1b_drive::drive_scan(&mut e, false).is_some());
        assert!(!e.found.fors.contains_key(&140));
    }
}
