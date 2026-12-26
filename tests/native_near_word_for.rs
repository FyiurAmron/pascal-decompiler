#![cfg(not(feature = "python"))]

use tpdecomp_rs::s1b::{Engine, SpanCtx};
use tpdecomp_rs::s1b_drive::drive_scan;
use tpdecomp_rs::s6::disassemble_rs;

fn scan(code: &[u8], depth: i64) -> Engine {
    let mut ctx = SpanCtx { body_end: code.len() as i64, allow_for: true, ..Default::default() };
    ctx.frame_locals.insert(depth, ("I".into(), "word".into()));
    ctx.frame_locals.insert(2, ("J".into(), "word".into()));
    let mut e = Engine::new(disassemble_rs(code, 0, &Default::default()), ctx, true);
    drive_scan(&mut e, true).unwrap();
    e
}

// Static TPC 7.01. Repeated Inc(J) statements preserve the branch distances.
fn shallow() -> Vec<u8> {
    let mut code = vec![0xc7, 0x46, 0xfc, 1, 0, 0xeb, 3, 0xff, 0x46, 0xfc];
    code.extend([0xff, 0x46, 0xfe].repeat(45));
    code.extend([0x90, 0x90, 0x81, 0x7e, 0xfc, 200, 0, 0x74, 3, 0xe9, 0x6a, 0xff]);
    code
}

#[test]
fn shallow_word_keeps_the_body_between_increment_and_compare() {
    let e = scan(&shallow(), 4);
    let row = &e.found.fors[&0];
    assert_eq!((row.0, row.1, row.2), (10, 147, 157));
    assert_eq!(row.3, "  for I := 1 to 200 do");
}

#[test]
fn deep_word_with_indexed_string_escape_to_loop_exit() {
    let mut code = vec![0xc7, 0x86, 0xfe, 0xfd, 201, 0, 0xeb, 4, 0xff, 0x86, 0xfe, 0xfd];
    code.extend([0xff, 0x46, 0xfe].repeat(16));
    code.extend([0x90, 0x90, 0x8b, 0x86, 0xfe, 0xfd, 0x2d, 200, 0, 0xba, 31, 0,
                 0xf7, 0xe2, 0x8b, 0xf8, 0x80, 0xbd, 0x50, 0, 0, 0x75, 2, 0xeb, 124]);
    code.extend([0xff, 0x46, 0xfe].repeat(37));
    code.extend([0x90, 0x90, 0x81, 0xbe, 0xfe, 0xfd, 210, 0, 0x74, 3, 0xe9, 0x37, 0xff,
                 0xff, 0x46, 0xfe]);
    let e = scan(&code, 514);
    let row = &e.found.fors[&0];
    assert_eq!((row.0, row.1, row.2), (12, 198, 209));
    assert_eq!(row.3, "  for I := 201 to 210 do");
    assert_eq!(e.insns[e.by_addr[&83] as usize].branch_target, Some(row.2));
}

#[test]
fn rejects_counter_writes_mismatched_comparisons_and_reversed_bounds() {
    for (offset, value) in [(12, 0xfc), (149, 0xfe), (3, 201)] {
        let mut code = shallow();
        code[offset] = value;
        assert!(scan(&code, 4).found.fors.is_empty());
    }
}
