use std::path::Path;
use tpdecomp_rs::ne::reconstruct_project;

fn listing(procedures: &[u8]) -> String {
    let imported = procedures.windows(5).position(|w| w == b"\x9a\xff\xff\0\0")
        .map(|at| [3, 1, 34 + at as u8, 0, 1, 0, 42, 0]);
    let raw = super::executable::project_image(procedures, imported.as_slice());
    let (files, _) = reconstruct_project(&raw, Path::new("frame.exe"), &mut |_| {}).unwrap();
    files.sources["TPD0001.PAS"].clone()
}

#[test]
fn wide_load_uses_the_callers_address_or_numeric_pair() {
    // Both calls pass four bytes to MOV ECX,[BP+4]; RET 4.
    for (pushes, kind) in [([0x52, 0x50], "LongInt"), ([0x1e, 0x57], "Pointer")] {
        let mut code = b"\x55\x89\xe5".to_vec();
        code.extend(pushes);
        code.extend_from_slice(b"\xe8\x02\0\xc9\xcb\x55\x89\xe5\x66\x8b\x4e\x04\xc9\xc2\x04\0");
        let source = listing(&code);
        assert!(source.contains(&format!("(A0: {kind})")), "{source}");
        assert!(source.contains("$66, $8B"), "{source}");
    }
}

#[test]
fn a_wide_read_cannot_cross_the_cleanup_boundary() {
    let source = listing(b"\x55\x89\xe5\x50\xe8\x02\0\xc9\xcb\x55\x89\xe5\x66\x8b\x4e\x04\xc9\xc2\x02\0");
    assert!(source.contains("assembly fallback (recover)"), "{source}");
}

#[test]
fn interrupted_argument_walk_needs_an_independent_complete_caller() {
    // The imported call has unknown stack cleanup. Its result completes
    // a pair of arguments. A second call pushes both words directly.
    let mut code = b"\x55\x89\xe5\x53\x9a\xff\xff\0\0\x50\xe8\x07\0\x53\x50\xe8\x02\0\xc9\xcb\
        \x55\x89\xe5\x8b\x46\x06\x03\x46\x04\xc9\xc2\x04\0".to_vec();
    let source = listing(&code);
    assert!(source.contains("(A0: Word; A1: Word)"), "{source}");
    code[13] = 0x90; // A genuinely short second call cannot corroborate it.
    let source = listing(&code);
    assert!(source.contains("assembly fallback (recover)"), "{source}");
}

#[test]
fn child_reads_both_owner_parameters_through_a_frame_link() {
    // Wrapper calls the owner after the child. The owner itself never
    // reads its two arguments. The child reloads DI for each SS access.
    let source = listing(b"\x55\x89\xe5\x50\x53\xe8\x17\0\xc9\xcb\
        \x55\x89\xe5\x8b\x7e\x04\x36\x8b\x45\x06\x8b\x7e\x04\x36\x8a\x45\x04\xc9\xc2\x02\0\
        \x55\x89\xe5\x55\xe8\xe4\xff\xc9\xc2\x04\0");
    assert!(source.contains("(A0: Word; A1: Byte)"), "{source}");
}
