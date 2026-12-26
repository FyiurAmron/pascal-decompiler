#![cfg(not(feature = "python"))]

//! Declarations that the finished sources prove more precisely.

use indexmap::IndexMap;
use tpdecomp_rs::bundle_data::name_random_seed;

fn files(sources: &[(&str, &str)]) -> IndexMap<String, String> {
    sources.iter().map(|&(name, text)| (name.into(), text.into())).collect()
}

const VIEW: &str = "  G00C4: array[0..1] of Integer absolute System.RandSeed;\n";

#[test]
fn whole_seed_accesses_name_the_system_variable() {
    let mut sources = files(&[
        ("A.PAS", &format!("var\n{VIEW}  L1: Byte;\nbegin\n  LongInt(G00C4) := 5;\nend.\n")),
        ("B.PAS", "begin\n  LongInt(G00C4) := Random(7);\nend.\n"),
    ]);
    name_random_seed(&mut sources);
    assert_eq!(sources["A.PAS"], "var\n  L1: Byte;\nbegin\n  RandSeed := 5;\nend.\n");
    assert_eq!(sources["B.PAS"], "begin\n  RandSeed := Random(7);\nend.\n");
}

#[test]
fn one_word_access_keeps_the_seed_view_everywhere() {
    let original = files(&[
        ("A.PAS", &format!("var\n{VIEW}begin\n  LongInt(G00C4) := 5;\nend.\n")),
        ("B.PAS", "begin\n  G00C4[1] := 0;\nend.\n"),
    ]);
    let mut sources = original.clone();
    name_random_seed(&mut sources);
    assert_eq!(sources, original);
}
