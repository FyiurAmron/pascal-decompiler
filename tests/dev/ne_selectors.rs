use super::executable::project_image;
use std::path::Path;
use tpdecomp_rs::ne::reconstruct_project;

#[test]
fn callback_stores_keep_both_symbolic_words() {
    // Load DX:AX, store the two words, and return. The callback follows.
    let raw = project_image(b"\x55\x89\xe5\xb8\x33\0\xba\xff\xff\xa3\x60\0\x89\x16\x62\0\xc9\xcb\
        \x55\x89\xe5\x90\xc9\xcb", &[[2, 0, 40, 0, 1, 0, 51, 0]]);
    let (files, _) = reconstruct_project(&raw, Path::new("sample.exe"), &mut |_| {}).unwrap();
    let unit = &files.sources["TPD0001.PAS"];
    assert!(unit.contains("mov ax, offset P0001_0033"), "{unit}");
    assert!(unit.contains("mov dx, seg P0001_0033"), "{unit}");
    assert!(!unit.contains("assembly fallback (reloc)"), "{unit}");
}

#[test]
fn callback_pushes_retain_the_selector_entry() {
    // Both halves of the AX:DI argument reference the following routine.
    let raw = project_image(b"\x55\x89\xe5\xbf\x33\0\xb8\xff\xff\x50\x57\x83\xc4\x04\x90\x90\xc9\xcb\
        \x55\x89\xe5\x90\xc9\xcb", &[[2, 0, 40, 0, 1, 0, 51, 0]]);
    let (files, _) = reconstruct_project(&raw, Path::new("sample.exe"), &mut |_| {}).unwrap();
    let unit = &files.sources["TPD0001.PAS"];
    assert!(unit.contains("mov di, offset P0001_0033"), "{unit}");
    assert!(unit.contains("mov ax, seg P0001_0033"), "{unit}");
}

#[test]
fn data_selector_chain_uses_declared_data_symbol() {
    // Two MOV DX,SEG data / MOV DS,DX pairs share a selector fixup.
    let raw = project_image(b"\x55\x89\xe5\xba\x2a\0\x8e\xda\xba\xff\xff\x8e\xda\
        \xc7\x06\x60\0\x07\0\xc9\xcb", &[[2, 0, 37, 0, 3, 0, 0, 0]]);
    let (files, _) = reconstruct_project(&raw, Path::new("sample.exe"), &mut |_| {}).unwrap();
    let unit = &files.sources["TPD0001.PAS"];
    assert_eq!(unit.matches("mov dx, seg G0060").count(), 2, "{unit}");
    assert!(files.sources["TPD0003.PAS"].contains("G0060"));
    assert!(!unit.contains("assembly fallback (reloc)"), "{unit}");
}

#[test]
fn unrelated_word_stores_do_not_establish_a_callback() {
    // The second destination is four bytes above the first. Even a
    // matching entry address does not establish a DX:AX pointer store.
    let raw = project_image(b"\x55\x89\xe5\xb8\x33\0\xba\xff\xff\xa3\x60\0\x89\x16\x64\0\xc9\xcb\
        \x55\x89\xe5\x90\xc9\xcb", &[[2, 0, 40, 0, 1, 0, 51, 0]]);
    let (files, _) = reconstruct_project(&raw, Path::new("sample.exe"), &mut |_| {}).unwrap();
    let unit = &files.sources["TPD0001.PAS"];
    assert!(unit.contains("0021: assembly fallback (reloc)"), "{unit}");
    assert!(!unit.contains("offset P0001_0033"), "{unit}");
}
