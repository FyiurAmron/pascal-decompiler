use tpdecomp_rs::bundle_render::BundleFiles;

/// Pin the gotos of each source. Sources without an entry must have none.
pub fn assert_gotos(files: &BundleFiles, expected: &[(&str, usize)]) {
    let goto = regex::Regex::new(r"\bgoto Lbl[0-9A-F]{4}\b").unwrap();
    let counts: Vec<_> = files.sources.iter()
        .map(|(name, source)| (name.as_str(), goto.find_iter(source).count()))
        .filter(|&(_, count)| count != 0).collect();
    let mut expected = expected.to_vec();
    expected.sort_unstable();
    let mut actual = counts;
    actual.sort_unstable();
    assert_eq!(actual, expected);
}
