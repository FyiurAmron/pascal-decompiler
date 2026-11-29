use super::{hole_cover, recover_parameters, string_copy};
use crate::s6::disassemble_rs;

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
