use std::collections::HashSet;
use std::path::Path;
use std::sync::OnceLock;

use super::StockCatalog;
use crate::exe::{decode_main, qualify_segments};
use crate::mz::parse_mz_bytes;
use crate::toolchain::bundled_tpls_at;

fn root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
}

fn catalog() -> &'static StockCatalog {
    static CATALOG: OnceLock<StockCatalog> = OnceLock::new();
    CATALOG.get_or_init(|| StockCatalog::discover(root()))
}

#[test]
#[ignore = "requires the installed stock toolchains"]
fn identical_crt_providers_are_one_match() {
    let mz = parse_mz_bytes(include_bytes!("../../corpus/OTCHLAN.EXE")).unwrap();
    let main = decode_main(&mz);
    let segments = qualify_segments(&mz, main.system_segment, &bundled_tpls_at(root()).unwrap());
    let kinds: std::collections::HashMap<_, _> =
        segments.iter().map(|s| (s.paragraph, s.kind)).collect();
    let inits = crate::exe::unit_init_entries(&main.instructions);
    let matched = |patches: &[super::PatchedUnit]| {
        let mut layout = crate::exe::bundle_layout(&mz, |p| kinds.get(&p).copied());
        catalog().bind_with_patches(&mz, &mut layout, &kinds, &inits, patches)
            .1.get(&0x1b4c).map(|p| p.index)
    };
    let crt = || super::PatchedUnit::discover(root()).into_iter()
        .find(|p| p.name == "Crt" && p.index == 1).unwrap();
    let mut patches = [crt(), crt()];
    patches[1].index = 9;
    assert_eq!(matched(&patches[..1]), Some(1));
    assert_eq!(matched(&patches), Some(1));
    // Same matched block and exports, but different TPU content.
    patches[1].bytes.push(0);
    assert_eq!(matched(&patches), None);
}

#[test]
#[ignore = "requires the installed stock toolchains"]
fn stock_init_registry_covers_bundled_toolchains() {
    let registry = &catalog().initializers;
    let names: HashSet<_> = registry.iter().map(|entry| {
        (entry.unit.to_ascii_lowercase(), entry.provider.build)
    }).collect();
    for (unit, build) in [("crt", "7.0"), ("crt", "7.01"), ("printer", "7.0")] {
        assert!(names.contains(&(unit.into(), build)));
    }
    let crt = registry.iter().find(|entry| entry.unit == "Crt" && entry.provider.build == "7.01").unwrap();
    assert_eq!(crt.code.len(), 46);
    for missing in ["system", "overlay", "dos", "strings", "math", "windos", "winapi", "wintypes", "winprocs", "win31"] {
        assert!(!names.iter().any(|(name, _)| name == missing), "{missing}");
    }
}

#[test]
#[ignore = "requires the installed stock toolchains"]
fn stock_code_identifies_dos_date_block() {
    let raw = include_bytes!("../../corpus/OTCHLAN.EXE");
    let mz = parse_mz_bytes(raw).unwrap();
    let main = decode_main(&mz);
    let libraries = bundled_tpls_at(root()).unwrap();
    let segments = qualify_segments(&mz, main.system_segment, &libraries);
    let dos = segments.iter().find(|seg| seg.paragraph == 0x1b44).unwrap();
    let crt = segments.iter().find(|seg| seg.paragraph == 0x1b4c).unwrap();
    let catalog = catalog();
    let hits = catalog.match_segment(&mz, dos.paragraph, dos.size, None).unwrap().code;
    let units: HashSet<_> = hits.iter().map(|hit| (hit.block.unit.as_str(), hit.block.provider.build)).collect();
    for unit in [("Dos", "7.0"), ("Dos", "7.01"), ("DOS", "5.5")] {
        assert!(units.contains(&unit), "{unit:?}");
    }
    let placed: Vec<_> = hits.iter().filter(|hit| hit.block.unit == "Dos" && hit.block.provider.build == "7.01").collect();
    assert_eq!(placed.len(), 1);
    assert_eq!(placed[0].offset, 0);
    let names: Vec<_> = placed[0].block.entries.iter().map(|(name, _)| name.as_str()).collect();
    assert_eq!(names, ["GetDate", "GetTime", "SetDate", "SetTime"]);
    let hits = catalog.match_segment(&mz, crt.paragraph, crt.size, None).unwrap().code;
    assert!(!hits.iter().any(|hit| hit.block.unit == "Crt" && matches!(hit.block.provider.build, "7.0" | "7.01")));
}

#[test]
#[ignore = "requires the installed stock toolchains"]
fn stock_data_start_follows_the_linked_var_block() {
    let raw = include_bytes!("../../corpus/BOMBKI/MONSTRAM.EXE");
    let mut mz = parse_mz_bytes(raw).unwrap();
    let main = decode_main(&mz);
    let libraries = bundled_tpls_at(root()).unwrap();
    let segments = qualify_segments(&mz, main.system_segment, &libraries);
    let starts = |mz: &_| segments.iter().map(|segment| {
        (segment.paragraph, catalog().data_start(mz, segment.paragraph, segment.size))
    }).collect::<Vec<_>>();
    // Crt declares 20 bytes. System's variables follow them.
    let linked = [(0, None), (3, None), (0x4e, Some(0x64)), (0xb0, Some(0x78)), (0x12a, None)];
    assert_eq!(starts(&mz), linked);

    // A single operand that disagrees leaves the block without a position.
    let crt = catalog().match_segment(&mz, 0x4e, segments[2].size, None).unwrap();
    let hit = &crt.code[0];
    let site = 0x4e0 + hit.offset + hit.block.data[0].0;
    mz.image[site] ^= 2;
    assert_eq!(starts(&mz)[2], (0x4e, None));
}
