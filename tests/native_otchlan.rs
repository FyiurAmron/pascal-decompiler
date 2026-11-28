#![cfg(not(feature = "python"))]

#[test]
#[ignore = "requires the installed stock Turbo Pascal libraries"]
fn matches_otchlan_patched_crt() {
    use std::path::Path;
    use tpdecomp_rs::exe::{bundle_layout, decode_main, qualify_segments, unit_init_entries};
    use tpdecomp_rs::mz::parse_mz_bytes;
    use tpdecomp_rs::stock_catalog::StockCatalog;

    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let catalog = StockCatalog::discover(root);
    let image = parse_mz_bytes(include_bytes!("../corpus/OTCHLAN.EXE")).unwrap();
    let paragraph = 6988;
    let main = decode_main(&image);
    let init = unit_init_entries(&main.instructions)[&paragraph];
    let end = image.relocation_segment_ranges().into_iter()
        .find_map(|(start, end)| (start == paragraph).then_some(end)).unwrap();
    let matches = catalog.match_segment(&image, paragraph, (end - paragraph) * 16, Some(init)).unwrap();
    let code = &image.image[paragraph as usize * 16..end as usize * 16];
    let relocs = image.relocs.iter().filter_map(|&(holder, offset)| {
        (holder == paragraph).then_some(offset as usize)
    }).collect();
    let windows = catalog.match_windows(code, &relocs, Some(init as usize), &matches, &["7.01", "7.0"], 24);
    assert_eq!(windows.len(), 1);
    assert_eq!((windows[0].block.unit.as_str(), windows[0].block.index, windows[0].offset), ("Crt", 2, 59));
    assert_eq!(windows[0].builds, ["7.01", "7.0"]);
    let expected = std::collections::BTreeMap::from([
        (0x177, "TextMode"), (0x18C, "Window"), (0x1CC, "ClrScr"), (0x1E6, "ClrEol"),
        (0x1FA, "InsLine"), (0x1FF, "DelLine"), (0x21F, "GotoXY"), (0x24B, "WhereX"),
        (0x257, "WhereY"), (0x263, "TextColor"), (0x27D, "TextBackground"),
        (0x295, "LowVideo"), (0x29B, "HighVideo"), (0x2A1, "NormVideo"), (0x2A8, "Delay"),
        (0x2D4, "Sound"), (0x301, "NoSound"), (0x308, "KeyPressed"), (0x31A, "ReadKey"),
        (0x33C, "AssignCrt"),
    ]);
    for build in ["7.01", "7.0"] {
        let names: std::collections::BTreeMap<_, _> = windows[0].names.iter()
            .filter(|(_, _, provider)| *provider == build)
            .map(|(offset, name, _)| (*offset, name.as_str())).collect();
        assert_eq!(names, expected, "{build}");
    }
    assert_eq!(windows[0].differences.iter().map(|diff| (diff.offset, diff.patched.len())).collect::<Vec<_>>(),
        [(41, 1), (44, 1), (47, 1), (50, 2), (54, 2), (58, 28)]);

    let kinds: std::collections::HashMap<_, _> = qualify_segments(&image, main.system_segment, &Default::default())
        .into_iter().map(|segment| (segment.paragraph, segment.kind)).collect();
    let mut layout = bundle_layout(&image, |paragraph| kinds.get(&paragraph).copied());
    let bound = catalog.bind_units(&image, &mut layout, &kinds, &unit_init_entries(&main.instructions));
    assert!(bound.patched_paragraphs.contains(&paragraph));
    assert!(!bound.demoted.contains_key(&paragraph));
}
