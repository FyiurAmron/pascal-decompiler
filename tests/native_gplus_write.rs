#![cfg(not(feature = "python"))]

use tpdecomp_rs::model::HelperMirror;
use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;

// Static TPC 7.0 W23, {$G+,I-,S-}. Keep the original System calls.
fn output(code: &[u8]) -> Engine {
    let ctx = SpanCtx {
        body_end: code.len() as i64,
        g_plus: true, io_bare: true, rtl_safe: true, system_seg: Some(0x11),
        helpers: [(0x878, "text_write_str"), (0x900, "text_write_long"),
                  (0x7e5, "text_writeln"), (0x303, "max_avail"), (0x2e7, "mem_avail")]
            .into_iter().map(|(off, name)| (off, HelperMirror {
                name: name.into(), pops: 0, framed: false, note: String::new(),
            })).collect(),
        frame_locals: [(256, ("F".into(), "text".into())), (286, ("S".into(), "string".into()))].into(),
        variables: [(0x152, ("Output".into(), "text".into()))].into(),
        record_text: [(0x3a, b"Need ".to_vec()), (0x4a, b" more".to_vec())].into(),
        ..Default::default()
    };
    let mut engine = Engine::new(disassemble_rs(code, 0, &Default::default()), ctx, false);
    engine.standard_files.insert(0x152);
    engine
}

#[test]
fn frame_text_and_string() {
    let mut e = output(&[
        0x8d, 0xbe, 0, 0xff, 0x16, 0x57, 0x8d, 0xbe, 0xe2, 0xfe, 0x16, 0x57,
        0x6a, 0, 0x9a, 0x78, 8, 0x11, 0, 0x9a, 0xe5, 7, 0x11, 0,
    ]);
    assert!(matches!(e.attempt_write(0), RowVerdict::Commit(9)));
    assert_eq!(e.found.flats[&0].1, ["  WriteLn(F, S);"]);
    assert_eq!(e.ctx.i_minus, [true]);
}

#[test]
fn direct_heap_result_with_field_width() {
    let code = [
        0xbf, 0x52, 1, 0x1e, 0x57, 0x9a, 0xe7, 2, 0x11, 0,
        0x52, 0x50, 0x6a, 8, 0x9a, 0, 9, 0x11, 0, 0x9a, 0xe5, 7, 0x11, 0,
    ];
    let mut e = output(&code);
    assert!(matches!(e.attempt_write(0), RowVerdict::Commit(9)));
    assert_eq!(e.found.flats[&0].1, ["  WriteLn(MemAvail:8);"]);
    let mut e = output(&code);
    e.ctx.g_plus = false;
    assert!(!matches!(e.attempt_write(0), RowVerdict::Commit(_)));
}

#[test]
fn heap_difference_between_literals() {
    let mut code = [
        0xbf, 0x52, 1, 0x1e, 0x57, 0xbf, 0x3a, 0, 0x0e, 0x57, 0x6a, 0,
        0x9a, 0x78, 8, 0x11, 0, 0x9a, 3, 3, 0x11, 0,
        0x8b, 0xc8, 0x8b, 0xda, 0xb8, 0x30, 0x57, 0xba, 5, 0, 0x2b, 0xc1, 0x1b, 0xd3,
        0x52, 0x50, 0x6a, 0, 0x9a, 0, 9, 0x11, 0,
        0xbf, 0x4a, 0, 0x0e, 0x57, 0x6a, 0, 0x9a, 0x78, 8, 0x11, 0,
        0x9a, 0xe5, 7, 0x11, 0, 0x90,
    ];
    let mut e = output(&code);
    assert!(matches!(e.attempt_write(0), RowVerdict::Commit(25)));
    assert_eq!(e.found.flats[&0].1, ["  WriteLn('Need ', 350000 - MaxAvail, ' more');"]);
    assert_eq!(e.found.order, [0x3a, 0x4a]);
    for (index, bad) in [(20, 0x12), (35, 0xd1), (36, 0x50)] {
        let saved = code[index];
        code[index] = bad;
        let mut e = output(&code);
        assert!(!matches!(e.attempt_write(0), RowVerdict::Commit(_)));
        assert!(e.found.order.is_empty() && e.ctx.i_minus.is_empty());
        code[index] = saved;
    }
}
