use super::{hole_cover, join_long_values, recover_parameters, slot, string_copy};
use crate::s6::disassemble_rs;

#[test]
fn long_value_idioms_join_two_word_slots() {
    let join = |code: &[u8], words: &[i64]| {
        let body = disassemble_rs(code, 0, &Default::default());
        let mut slots: Vec<_> = words.iter().rev().map(|&offset| slot(offset, 2, false, "Word", None)).collect();
        join_long_values(&body, &mut slots);
        slots.iter().map(|slot| (slot.offset, slot.typename.clone())).collect::<Vec<_>>()
    };
    let long = |offset| vec![(offset, "LongInt".to_owned())];
    // `mov ax, [bp+4]; mov dx, [bp+6]` (N29), and the compare in memory (M17).
    assert_eq!(join(b"\x8b\x46\x04\x8b\x56\x06", &[4, 6]), long(4));
    assert_eq!(join(b"\x83\x7e\x06\x00\x7f\x08\x7c\x23\x83\x7e\x04\x05", &[4, 6]), long(4));
    // Pushed words may be two Words passed on (DIGIWARR) or a Real (N30),
    // and other loads are two Words.
    let words = |offsets: &[i64]| offsets.iter().rev().map(|&offset| (offset, "Word".to_owned())).collect::<Vec<_>>();
    assert_eq!(join(b"\xff\x76\x06\xff\x76\x04", &[4, 6]), words(&[4, 6]));
    assert_eq!(join(b"\xff\x76\x08\xff\x76\x06\xff\x76\x04", &[4, 6, 8]), words(&[4, 6, 8]));
    assert_eq!(join(b"\x8b\x46\x06\x8b\x56\x04", &[4, 6]), words(&[4, 6]));
}

#[test]
fn string_copy_at_needs_length_idiom() {
    let helpers = Default::default();
    let block = disassemble_rs(b"\xc5\x76\x06\xb9\x00\x03\xf3\xa4", 0, &Default::default());
    assert!(string_copy(&block, 0, &helpers).is_none());
    let stringy = disassemble_rs(b"\xc5\x76\x06\xac\xaa\x91\x30\xed\xf3\xa4", 0, &Default::default());
    assert_eq!(string_copy(&stringy, 0, &helpers), Some((true, None)));
    let (slots, reason) = recover_parameters(&block, 4, true, &[4], &Default::default(), &helpers, &[]).unwrap();
    let actual: Vec<_> = slots.iter()
        .map(|slot| (slot.offset, slot.size, slot.is_var, slot.typename.as_str())).collect();
    assert_eq!(actual, [(6, 4, false, "Pointer")]);
    assert!(reason.contains("pointer@6"));
}

#[test]
fn hole_covering_args_tiles_multi_arg_holes() {
    let word = ("word".to_owned(), 1);
    let far = ("far".to_owned(), 2);
    let one = [[vec![word; 10], vec![far.clone(); 11]].concat()];
    assert_eq!(hole_cover(&one, 6, 70, 6, 10), [(4, "Pointer")]);
    assert_eq!(hole_cover(&one, 6, 70, 14, 26), [(4, "Pointer"); 3]);
    assert_eq!(hole_cover(&one, 6, 70, 50, 54), [(2, "Word"); 2]);
    assert_eq!(hole_cover(&one, 6, 70, 6, 14), [(4, "Pointer"); 2]);
    assert!(hole_cover(&one, 6, 70, 14, 20).is_empty());
    let two = [vec![far.clone(), far.clone()], vec![far, ("word".into(), 2)]];
    assert!(hole_cover(&two, 6, 14, 6, 14).is_empty());
    assert!(hole_cover(&[], 6, 14, 6, 14).is_empty());
}
