use super::{prepared_objects, BundleFiles};
use crate::exe_bundle::system_alias_evidence;
use crate::system_recovery::{place_system_unit, LINKED_NOTE};
use indexmap::IndexMap;
use std::collections::BTreeSet;
use std::path::Path;

fn apply(files: &mut BundleFiles, unit: &str, public: &str, extras: &IndexMap<String, i64>,
    pinned: bool, rejected_aliases: Option<&BTreeSet<String>>,
) {
    let filename = format!("{unit}.PAS");
    let other_sources = files.sources.iter().filter(|(name, _)| *name != &filename)
        .map(|(_, source)| source.as_str());
    let placement = place_system_unit(unit, public, extras, other_sources, pinned,
        system_alias_evidence(Some(files.sources[&filename].as_str()), unit, rejected_aliases), false);
    placement.apply(unit, public, &mut files.sources, &mut files.binaries).unwrap();
}

const MAIN: &str = "unit BOMBKI;\ninterface\nuses TPD1C71, TPD0F5D;\nimplementation\nend.\n";
const GUEST: &str = "unit TPD0F5D;\ninterface\nuses TPD1C71;\nimplementation\nend.\n";

fn system_files(main: String, stub: String) -> BundleFiles {
    BundleFiles {
        sources: [("BOMBKI.PAS".into(), main), ("TPD1C71.PAS".into(), stub)].into(),
        binaries: [("TPD1C71.OBJ".into(), b"obj".to_vec())].into(),
        ..Default::default()
    }
}

#[test]
fn demote_unreferenced_system() {
    let stub = format!("unit TPD1C71;\n{LINKED_NOTE}\ninterface\n\
        procedure TPDR1C71;\nprocedure TPDR1D49;\n{{$L TPD1C71.OBJ}}\nimplementation\n\
        procedure TPDR1C71; external;\nprocedure TPDR1D49; external;\nend.\n");
    let extras = [("TPDR1D49".into(), 0xd80)].into();
    for demand in ["  call TPDR1C71 + 0291h\n", "  call TPDR1D49\n", "  x := TPD1C71.G0052;\n"] {
        let mut files = system_files(format!("{MAIN}{demand}"), stub.clone());
        let original = files.clone();
        apply(&mut files, "TPD1C71", "TPDR1C71", &extras, false, None);
        assert_eq!(files.sources, original.sources);
        assert_eq!(files.binaries, original.binaries);
    }
    let mut files = system_files(MAIN.into(), stub);
    files.sources.insert("TPD0F5D.PAS".into(), GUEST.into());
    files.binaries.insert("TPD0F5D.OBJ".into(), b"obj".to_vec());
    apply(&mut files, "TPD1C71", "TPDR1C71", &extras, false, None);
    assert!(!files.sources.contains_key("TPD1C71.PAS"));
    assert!(!files.binaries.contains_key("TPD1C71.OBJ"));
    assert_eq!(files.binaries["_TPD1C71.OBJ"], b"obj");
    let doc = &files.sources["_TPD1C71.PAS"];
    assert!(doc.contains("unit _TPD1C71;"));
    assert!(doc.contains("{$L _TPD1C71.OBJ}"));
    assert!(doc.contains("documentation only: System unit equivalent"));
    assert!(doc.contains("procedure TPDR1C71; external;"));
    assert!(!files.sources["BOMBKI.PAS"].contains("TPD1C71"));
    assert!(files.sources["BOMBKI.PAS"].contains("uses TPD0F5D;"));
    assert!(!files.sources["TPD0F5D.PAS"].contains("uses"));
    assert!(files.sources.contains_key("TPD0F5D.PAS"));
    assert!(files.binaries.contains_key("TPD0F5D.OBJ"));
    assert!(!prepared_objects(&files, Path::new(""), &Default::default()).contains_key("_TPD1C71.OBJ"));
}

#[test]
fn demote_pinned_system_survives_without_text_demand() {
    let stub = "unit TPD1C71;\ninterface\nprocedure TPDR1C71;\n{$L TPD1C71.OBJ}\n\
        implementation\nprocedure TPDR1C71; external;\nend.\n";
    let mut files = system_files(MAIN.replace("TPD1C71, ", ""), stub.into());
    files.sources.insert("TPD0F5D.PAS".into(), GUEST.into());
    apply(&mut files, "TPD1C71", "TPDR1C71", &Default::default(), true, None);
    assert!(files.sources.contains_key("TPD1C71.PAS"));
    assert!(files.binaries.contains_key("TPD1C71.OBJ"));
    assert!(files.sources["TPD0F5D.PAS"].contains("uses TPD1C71;"));
}

#[test]
fn demote_system_alias_links_symbol_only() {
    const EVIDENCE: &str = "{ stock code match: System (7.0, 7.01) }\n";
    let stub = format!("unit TPD1BAE;\n{LINKED_NOTE}\n{EVIDENCE}interface\n\
        procedure TPDR1BAE;\n{{$L TPD1BAE.OBJ}}\nimplementation\nprocedure TPDR1BAE; external;\nend.\n");
    let main = "unit TPD0D57;\ninterface\nuses TPD1BAE;\nimplementation\nend.\n";
    let raw = format!("{main}  call TPDR1BAE + 10C9h\n");
    let run = |consumer: &str, stub: &str, extras: IndexMap<String, i64>, pinned, rejected_aliases| {
        let mut files = BundleFiles {
            sources: [("TPD0D57.PAS".into(), consumer.into()), ("TPD1BAE.PAS".into(), stub.into())].into(),
            binaries: [("TPD1BAE.OBJ".into(), b"full".to_vec())].into(),
            ..Default::default()
        };
        apply(&mut files, "TPD1BAE", "TPDR1BAE", &extras, pinned, Some(rejected_aliases));
        files
    };
    let allowed = BTreeSet::new();
    let rejected = ["TPD1BAE".into()].into();
    let alias = run(&raw, &stub, Default::default(), false, &allowed);
    assert!(alias.sources.contains_key("TPD1BAE.PAS"));
    assert!(alias.binaries.contains_key("TPD1BAE.OBJ"));
    assert!(alias.sources["TPD0D57.PAS"].contains("uses TPD1BAE;"));
    assert!(alias.sources["TPD1BAE.PAS"].contains("symbol-only alias, stock System provides"));
    assert_ne!(alias.binaries["TPD1BAE.OBJ"], b"full");
    assert!(alias.binaries["TPD1BAE.OBJ"].starts_with(b"\x80\x04\x00\x02::"));
    let pinned = run(&raw, &stub, Default::default(), true, &allowed);
    let pascal = run(&format!("{main}  x := TPD1BAE.G0052;\n"), &stub, Default::default(), false, &allowed);
    let fillers = run(&raw, &stub, [("TPDR1BFF".into(), 0x100)].into(), false, &allowed);
    let skipped = run(&raw, &stub, Default::default(), false, &rejected);
    let bare = run(&raw, &stub.replace(EVIDENCE, ""), Default::default(), false, &allowed);
    for retained in [pinned, pascal, fillers, skipped, bare] {
        assert_eq!(retained.binaries["TPD1BAE.OBJ"], b"full");
    }
}
