#![cfg(not(feature = "python"))]

use std::path::Path;
use std::sync::OnceLock;

use tpdecomp_rs::stock_patch::{find_matching_record, parse_stock_patch, stock_image_at, StockImage};
use tpdecomp_rs::tpu_layout::{read_tpu, TpuVersion};

fn root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
}

fn patches() -> std::path::PathBuf {
    root().join("tools/tp701.patches")
}

fn stock() -> &'static StockImage {
    static STOCK: OnceLock<StockImage> = OnceLock::new();
    STOCK.get_or_init(|| stock_image_at(root(), "Crt", "7.01").unwrap())
}

fn check(index: usize, pins: &[(usize, Option<&[u8]>, &[u8])]) {
    let text = std::fs::read_to_string(patches().join(format!("crt.tpu.patch.{index}"))).unwrap();
    let patch = parse_stock_patch(&text).unwrap();
    assert_eq!(patch.unit, "Crt");
    assert_eq!(patch.builds, ["7.01", "7.0"]);
    assert_eq!(patch.spans.len(), pins.len());
    for (span, &(offset, original, patched)) in patch.spans.iter().zip(pins) {
        assert_eq!(span.offset, offset);
        if let Some(original) = original {
            assert_eq!(span.original, original);
        }
        assert!(span.patched.windows(patched.len()).any(|part| part == patched));
    }
    let stock = stock();
    assert_eq!(patch.source, stock.source);
    assert_eq!(patch.source_sha256, stock.sha256);
    assert_eq!(patch.tpu_offset, stock.offset);
    let expected = std::fs::read(patches().join(format!("crt.tpu.{index}"))).unwrap();
    assert_eq!(patch.recreate(&stock.bytes).unwrap(), expected);
}

macro_rules! recorded_patch {
    ($name:ident, $index:literal, $pins:expr) => {
        #[test]
        #[ignore = "requires stock Turbo Pascal 7.01 library"]
        fn $name() {
            check($index, $pins);
        }
    };
}

recorded_patch!(recorded_rte200_patch_2, 2, &[
    (0x29, Some(b"\xa2"), b"\xa3"),
    (0x2c, Some(b"\xa2\x05"), b"\x40\xa3"),
    (0x2f, None, b"\x3b\xd1\x72\x05\xb8\xff\xff\xeb\x02"),
]);
recorded_patch!(recorded_rte200_patch_3, 3, &[(0x53, Some(b"\xb9\x37\x00"), b"\xb9\x7e\x00")]);
recorded_patch!(recorded_rte200_patch_4, 4, &[(0x53, Some(b"\xb9\x37\x00"), b"\xb9\xff\xff")]);
recorded_patch!(recorded_rte200_patch_5, 5, &[(0x53, Some(b"\xb9\x37\x00"), b"\xb9\xff\x00")]);
recorded_patch!(recorded_rte200_patch_6, 6, &[
    (0x3a, Some(b"\xbf\x6c\x00\x26\x8a\x1d\x26\x3a\x1d\x74\xfb\x26\x8a\x1d\xb8\xe4\xff\
                  \x99\xe8\x3c\x02\xf7\xd0\xf7\xd2\xb9\x37\x00\xf7\xf1"), &[0x90; 30]),
]);
recorded_patch!(recorded_rte200_patch_7, 7, &[(0x53, Some(b"\xb9\x37\x00\xf7\xf1"), b"\xb8\xff\xff\x90\x90")]);
recorded_patch!(recorded_rte200_patch_8, 8, &[(0x54, Some(b"\x37\x00"), b"\x27\x02")]);

#[test]
#[ignore = "requires stock Turbo Pascal 7.01 library"]
fn crt_patch_record_relocates_the_moved_code() {
    let patch = parse_stock_patch(&std::fs::read_to_string(patches().join("crt.tpu.patch.1")).unwrap()).unwrap();
    let window = patch.relocations.as_ref().unwrap();
    assert_eq!((window.start, window.end), (0x29, 0x56));
    assert_eq!(window.entries.iter().map(|(reloc, _)| reloc.offset).collect::<Vec<_>>(), [0x2a, 0x2e, 0x32]);
    let image = patch.recreate_from_provider(root()).unwrap();
    assert_eq!(image, std::fs::read(patches().join("crt.tpu.1")).unwrap());
    let unit = read_tpu(&image, TpuVersion::Tp70).unwrap();
    let block = &unit.code.blocks[patch.block];
    let game = tpdecomp_rs::mz::parse_mz_bytes(include_bytes!("../corpus/OTCHLAN.EXE")).unwrap();
    let start = 0x1b4c * 16 + patch.base;
    let code = &game.image[start..start + block.size as usize];
    let relocated: std::collections::HashSet<_> = block.relocs.iter()
        .flat_map(|reloc| [reloc.offset as usize, reloc.offset as usize + 1]).collect();
    let differences: Vec<_> = block.code.iter().zip(code).enumerate()
        .filter(|(pos, (original, linked))| !relocated.contains(pos) && original != linked)
        .map(|(pos, _)| pos).collect();
    assert!(differences.is_empty(), "{differences:04x?}");
}

#[test]
fn find_matching_record_ignores_comments() {
    let tmp = root().join("build/tmp");
    std::fs::create_dir_all(&tmp).unwrap();
    let directory = tmp.join(format!("native-stock-record-{}", std::process::id()));
    std::fs::create_dir(&directory).unwrap();
    let body = std::fs::read_to_string(patches().join("crt.tpu.patch.2")).unwrap();
    let filename = directory.join("crt.tpu.patch.1");
    std::fs::write(&filename, &body).unwrap();
    let stripped = body.lines().filter(|line| !line.starts_with('#')).collect::<Vec<_>>().join("\n") + "\n";
    assert_ne!(stripped, body);
    assert_eq!(find_matching_record(&directory, "crt", &stripped),
        Some(("crt.tpu.patch.1".into(), "crt.tpu.1".into())));
    let other = stripped.replacen("offset = 0x2C", "offset = 0x2D", 1);
    assert_ne!(other, stripped);
    assert_eq!(find_matching_record(&directory, "crt", &other), None);
    std::fs::write(&filename, "not a record\n").unwrap();
    assert_eq!(find_matching_record(&directory, "crt", &stripped), None);
    std::fs::remove_file(filename).unwrap();
    std::fs::remove_dir(directory).unwrap();
}
