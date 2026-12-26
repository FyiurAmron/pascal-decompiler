#![cfg(not(feature = "python"))]

use tpdecomp_rs::ancestor_arrays::Evidence;
use tpdecomp_rs::s6::disassemble_rs;

// TPC 7.0 G+, TPD0176 P7143: ShortInt(L1) * 413, two static links.
const ROW: &[u8] = b"\x8a\x46\xff\x98\x69\xc0\x9d\x01\x8b\x7e\x04\x36\x8b\x7d\x04\x03\xf8";

fn observe(e: &mut Evidence, prefix: &[u8], access: &[u8], hops: usize) {
    let bytes = [prefix, access].concat();
    e.observe(&disassemble_rs(&bytes, 0, &Default::default()), hops);
}

#[test]
fn biased_header_fields_keep_their_own_width_and_stride() {
    let mut e = Evidence::default();
    observe(&mut e, ROW, b"\x36\x80\xbd\x24\xdb\x01", 2); // cmp byte
    observe(&mut e, ROW, b"\x36\xfe\x85\x24\xdb", 2); // inc byte
    observe(&mut e, ROW, b"\x36\x8a\x95\x25\xdb", 2); // mov dl
    observe(&mut e, ROW, b"\x36\x88\x95\x27\xdb", 2); // mov [di+disp],dl
    let cell = [b"\x8a\x46\xfe\x98\x6b\xc0\x14\x8b\xd0".as_slice(), ROW, b"\x03\xfa"].concat();
    observe(&mut e, &cell, b"\x36\x89\x8d\x2a\xdb", 2);
    let mut locals = vec![("Frame".into(), "array[0..9085] of Byte".into(), 9086)];
    let arrays = e.declare(&mut locals, 9086);
    assert_eq!(locals.len(), 3);
    let (name, ty, size) = &locals[1];
    assert_eq!(*size, 0);
    assert!(ty.contains("Rows: array[1..21]") && !ty.contains("Cells:"));
    assert!(ty.contains("Gap2: array[0..0]") && ty.contains("Tail: array[0..408]"));
    for offset in [0, 1, 3] {
        assert_eq!(arrays.row_field(-0x24dc + offset, 413, 1, "I"), Some(format!("{name}.Rows[I].F{offset}")));
    }
    assert!(arrays.row_field(-0x24dc, 413, 2, "I").is_none());
    assert!(arrays.row_field(-0x24da, 413, 1, "I").is_none());
    assert!(arrays.row_field(-0x24d6, 413, 2, "I").is_none());
    assert!(arrays.element(-0x24dc, 413, 0, 1, "I", "J").is_none());
    assert!(arrays.element(-0x24d6, 413, 20, 2, "I", "J").is_some());
}

#[test]
fn retained_parent_link_supplies_both_adjacent_words() {
    // TPD0C6B P82FC: the selector is in the parent and DI stays live.
    let prefix = b"\x8b\x7e\x04\x36\x8a\x85\x11\xfd\x98\x6b\xc0\x19\x03\xf8";
    let pair = b"\x36\x89\x8d\x0e\xfd\x36\x89\x9d\x10\xfd";
    let mut e = Evidence::default();
    observe(&mut e, prefix, pair, 1);
    let mut locals = vec![("Frame".into(), "array[0..749] of Byte".into(), 750)];
    let arrays = e.declare(&mut locals, 750);
    let (name, ty, _) = &locals[1];
    assert!(ty.contains("Rows: array[1..29]"));
    assert_eq!(arrays.row_field(-754, 25, 2, "N"), Some(format!("{name}.Rows[N].F0")));
    assert_eq!(arrays.row_field(-752, 25, 2, "N"), Some(format!("{name}.Rows[N].F2")));
    assert!(arrays.row_field(-751, 25, 1, "N").is_none());
    let mut wrong = Evidence::default();
    observe(&mut wrong, prefix, pair, 2);
    let mut bare = locals[..1].to_vec();
    wrong.declare(&mut bare, 750);
    assert_eq!(bare.len(), 1);
}

#[test]
fn header_evidence_rejects_bad_links_clobbers_and_overlapping_fields() {
    let mut locals = vec![("Frame".into(), "array[0..9085] of Byte".into(), 9086)];
    let mut e = Evidence::default();
    for hops in [0, 1, 3] {
        observe(&mut e, ROW, b"\x36\xfe\x85\x24\xdb", hops);
    }
    observe(&mut e, ROW, b"\x26\xfe\x85\x24\xdb", 2); // ES
    observe(&mut e, ROW, b"\x47\x36\xfe\x85\x24\xdb", 2); // inc di
    observe(&mut e, ROW, b"\x36\x80\x85\x24\xdb\x01", 2); // add, not cmp
    e.declare(&mut locals, 9086);
    assert_eq!(locals.len(), 1);
    for byte in [0x24, 0x25] {
        let mut bad = Evidence::default();
        observe(&mut bad, ROW, b"\x36\x83\xbd\x24\xdb\x01", 2); // cmp word,imm8
        observe(&mut bad, ROW, &[0x36, 0xfe, 0x85, byte, 0xdb], 2);
        bad.declare(&mut locals, 9086);
        assert_eq!(locals.len(), 1);
    }
}
