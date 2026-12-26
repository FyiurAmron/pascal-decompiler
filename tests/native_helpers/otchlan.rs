use sha2::{Digest, Sha256};
use tpdecomp_rs::bundle_render::BundleFiles;
use tpdecomp_rs::reindent::code_ratio;

pub fn assert_otchlan(executable: &[u8], files: &BundleFiles) {
    assert_eq!(format!("{:x}", Sha256::digest(executable)),
        "616dc8e6b60281ecadf18745234f318ee79969650e0b58d5262a746314d620f2");

    // Only the runtime can supply code outside the application sources.
    for name in ["OTCHLAN.PAS", "TPD0CFB.PAS", "TPD0D57.PAS", "TPD13ED.PAS", "TPD17C6.PAS"] {
        let source = &files.sources[name];
        let (pascal, asm) = code_ratio(source);
        assert!(pascal > 0, "{name}");
        assert_eq!(asm, 0, "{name}");
        assert!(!source.contains("{$L ") && !source.contains(" external;"), "{name}");
    }
    for name in files.binaries.keys() {
        // Linking renames the Crt object to an underscore-prefixed audit file.
        assert!(matches!(name.trim_start_matches('_'), "Crt.TPU" | "Crt.OBJ" |
            "TPD1B44.OBJ" | "TPD1BAE.OBJ" | "TPDSYS.OBJ"), "unexpected binary: {name}");
    }
}
