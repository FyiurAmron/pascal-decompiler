#![cfg(not(feature = "python"))]

use std::path::Path;
use std::time::Duration;

use tpdecomp_rs::config::Config;
use tpdecomp_rs::tpu_objects::unit_objects;
use tpdecomp_rs::tpu_source::reconstruct_tpu_with_config;
use tpdecomp_rs::tpu_verify::verify_unit_rebuild;

#[test]
#[ignore = "requires installed Turbo Pascal 7.0 and a DOS emulator"]
fn solved_reconstruct_is_byte_perfect() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let work = root.join("build/tmp");
    let path = Path::new("OVERLAY.TPU");
    let original = include_bytes!("../corpus/TP70/TURBO.TPL/OVERLAY.TPU");
    let siblings = Default::default();

    // The library reconstruction honors its caller's checksum policy.
    // The CLI separately enables solving by default when tools are present.
    for solve_checksums in [false, true] {
        let config = Config { solve_checksums, ..Config::default() };
        let source = reconstruct_tpu_with_config(
            root, &work, original, path, &siblings, &config, Duration::from_secs(120),
        ).unwrap();
        let rebuilt = verify_unit_rebuild(
            root, &work, original, path, &source, unit_objects(original),
        ).unwrap();
        assert_eq!(rebuilt.version, Some("7.0"));
        let fresh = rebuilt.fresh.unwrap_or_else(|| panic!("{}", rebuilt.note.unwrap_or_default()));
        assert_eq!(fresh == original, solve_checksums, "OVERLAY.TPU with solve_checksums={solve_checksums}");
    }
}
