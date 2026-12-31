use std::path::Path;
use tpdecomp_rs::ne::{is_protected, reconstruct_main};

// Two startup calls, two calls sharing a fixup chain, shutdown and the
// beginning of the next procedure. The DOS entry is deliberately empty.
fn protected_image() -> Vec<u8> {
    let mut raw = vec![0; 256];
    raw[..2].copy_from_slice(b"MZ");
    raw[24] = 64;
    raw[60] = 64;
    let h = &mut raw[64..];
    h[..2].copy_from_slice(b"NE");
    h[20] = 2;
    h[22] = 1;
    h[28] = 2;
    h[30] = 1;
    h[34] = 64;
    h[40] = 80;
    h[42] = 82;
    h[50] = 4;
    h[64] = 16;
    h[66] = 34;
    h[69] = 1;
    h[82..86].copy_from_slice(b"\x03RTM");
    raw.extend_from_slice(b"\x01\0\x9a\xff\xff\0\0\x9a\xff\xff\0\0\x55\x89\xe5");
    raw.extend_from_slice(b"\x9a\x15\0\0\0\x9a\xff\xff\0\0\xc9\x31\xc0\x9a\xff\xff\0\0\x55");
    raw.extend_from_slice(&[4, 0]);
    for (flags, at, segment, offset) in [(1, 3, 1, 91), (0, 8, 2, 7), (0, 16, 1, 33), (0, 29, 2, 9)] {
        raw.extend_from_slice(&[3, flags, at, 0, segment, 0, offset, 0]);
    }
    raw
}

#[test]
fn protected_main_stops_at_shutdown_and_follows_chains() {
    let raw = protected_image();
    assert!(is_protected(&raw));
    let source = reconstruct_main(&raw, Path::new("sample.exe")).unwrap();
    assert_eq!(source.matches("P0001_0021;").count(), 2);
}

#[test]
fn malformed_protected_fixups_fail_cleanly() {
    let mut raw = protected_image();
    let path = Path::new("sample.exe");
    for end in 0..raw.len() {
        assert!(reconstruct_main(&raw[..end], path).is_err());
    }
    raw[256 + 16] = 16;
    assert!(reconstruct_main(&raw, path).is_err());
}
