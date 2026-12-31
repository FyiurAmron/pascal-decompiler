//! The tests under development, linked as a small program of their own.
//!
//! Start the test of a new feature here, and run it with `cargo dev`. Move the
//! file to `tests` once the feature is finished. A check that only reads the
//! reconstructed sources is an entry of `tests/data` and needs no code.

mod executable;
mod ne_parameters;
mod ne_selectors;
mod ne_shapes;
mod synthetic;
mod word_transfers;

/// A file that is not listed above would be skipped without a notice.
#[test]
fn every_test_file_is_listed() {
    let listed: Vec<_> = include_str!("main.rs").lines()
        .filter_map(|line| line.strip_prefix("mod ")?.strip_suffix(';')).collect();
    let directory = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/dev");
    let mut files: Vec<_> = std::fs::read_dir(directory).unwrap()
        .filter_map(|entry| entry.unwrap().file_name().into_string().unwrap().strip_suffix(".rs").map(str::to_owned))
        .filter(|name| name != "main").collect();
    files.sort();
    assert_eq!(listed, files);
}
