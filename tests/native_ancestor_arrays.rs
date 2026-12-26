#![cfg(not(feature = "python"))]

use tpdecomp_rs::ancestor_arrays::Evidence;
use tpdecomp_rs::s6::disassemble_rs;

// Static TPC 7.0 {$G+}: Grid.Rows[R].Cells[I].F0 := V, two links up.
fn store(op: u8, disp: i16) -> Vec<u8> {
    let [lo, hi] = disp.to_le_bytes();
    vec![
        0x8a, 0x46, 0xff, 0x98, 0x6b, 0xc0, 10, 0x8b, 0xd0,
        0x8b, 0x7e, 4, 0x36, 0x8a, 0x45, 10, 0x30, 0xe4, 0x69, 0xc0, 200, 0,
        0x8b, 0x7e, 4, 0x36, 0x8b, 0x7d, 4, 0x03, 0xf8, 0x03, 0xfa,
        0x36, op, 0x8d, lo, hi,
    ]
}

#[test]
fn packed_view_preserves_storage_and_field_widths() {
    let mut evidence = Evidence::default();
    for (op, disp) in [(0x88, -600), (0x89, -600), (0x88, -597)] {
        evidence.observe(&disassemble_rs(&store(op, disp), 0, &Default::default()), 2);
    }
    let mut locals = vec![("L904".into(), "array[0..903] of Byte".into(), 904)];
    let arrays = evidence.declare(&mut locals, 904);
    assert_eq!(locals.len(), 2);
    let (name, ty, size) = &locals[1];
    assert_eq!(*size, 0);
    assert!(ty.ends_with("end absolute L904"));
    assert!(ty.contains("Prefix: array[0..303]"));
    assert!(ty.contains("Rows: array[0..2]"));
    assert!(ty.contains("Cells: array[0..19]"));
    assert!(ty.contains("Gap2: array[0..0]"));
    assert!(ty.contains("Tail: array[0..5]"));
    let field = |d, w| arrays.element(d, 200, 10, w, "R", "I");
    let cell = format!("{name}.Rows[R].Cells[I]");
    assert_eq!(field(-600, 2), Some(format!("{cell}.F0")));
    assert_eq!(field(-600, 1), Some(format!("Byte({cell}.F0)")));
    assert_eq!(field(-597, 1), Some(format!("{cell}.F3")));
    assert_eq!(field(-597, 2), None);
    assert_eq!(field(-598, 1), None);
    assert_eq!(arrays.element(-600, 201, 10, 2, "R", "I"), None);
}

#[test]
fn biased_rows_and_incomplete_rows() {
    let mut evidence = Evidence::default();
    evidence.observe(&disassemble_rs(&store(0x89, -600), 0, &Default::default()), 2);
    let mut locals = vec![("Pad1".into(), "array[0..399] of Byte".into(), 400)];
    evidence.declare(&mut locals, 400);
    assert!(locals[1].1.contains("Rows: array[1..2]"));
    let mut small = vec![("Pad1".into(), "array[0..99] of Byte".into(), 100)];
    evidence.declare(&mut small, 100);
    assert_eq!(small.len(), 1);
}

#[test]
fn odd_rows_leave_a_packed_trailer_above_the_temps() {
    let mut code = store(0x89, -601);
    code[20] = 201;
    let mut evidence = Evidence::default();
    evidence.observe(&disassemble_rs(&code, 0, &Default::default()), 2);
    let mut locals = vec![("Pad1".into(), "array[0..399] of Byte".into(), 400)];
    let arrays = evidence.declare(&mut locals, 404);
    let ty = &locals[1].1;
    assert!(ty.contains("Rows: array[1..1]"));
    assert!(ty.contains("Prefix: array[0..3]"));
    assert!(ty.contains("Extra: array[0..0]"));
    assert!(arrays.element(-601, 201, 10, 2, "R", "I").is_some());
}

#[test]
fn require_exact_links_scales_and_nonoverlapping_fields() {
    let mut evidence = Evidence::default();
    let code = disassemble_rs(&store(0x89, -600), 0, &Default::default());
    evidence.observe(&code, 1);
    evidence.observe(&code, 3);
    for index in 2..code.len() {
        let mut bad = code.clone();
        bad[index].reloc = true;
        evidence.observe(&bad, 2);
    }
    let mut locals = vec![("Pad1".into(), "array[0..599] of Byte".into(), 600)];
    evidence.declare(&mut locals, 600);
    assert_eq!(locals.len(), 1);
    evidence.observe(&code, 2);
    evidence.observe(&disassemble_rs(&store(0x89, -599), 0, &Default::default()), 2);
    evidence.declare(&mut locals, 600);
    assert_eq!(locals.len(), 1);
}
