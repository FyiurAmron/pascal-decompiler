#![cfg(not(feature = "python"))]

use std::path::Path;
use std::sync::OnceLock;

use tpdecomp_rs::stock_patch::{find_matching_record, parse_stock_patch, stock_image_at, StockImage, StockPatch};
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

fn detected_patch() -> (i64, StockPatch, StockImage) {
    use tpdecomp_rs::mz::parse_mz_bytes;
    use tpdecomp_rs::stock_catalog::StockCatalog;

    let image = parse_mz_bytes(include_bytes!("../corpus/OTCHLAN.EXE")).unwrap();
    let catalog = StockCatalog::discover(root());
    let libraries = tpdecomp_rs::toolchain::bundled_tpls_at(root()).unwrap();
    let scans = catalog.scan_patch_windows(&image, &libraries);
    assert_eq!(scans.len(), 1);
    let (paragraph, scan) = &scans[0];
    let stock = stock_image_at(root(), &scan.block.unit, scan.builds[0]).unwrap();
    let record = StockPatch::from_window(scan, &stock).unwrap();
    (*paragraph, record, stock)
}

#[test]
fn patch_lookup_uses_the_library_digest_across_installations() {
    let text = include_str!("../tools/tp701.patches/crt.tpu.patch.1");
    let moved = text.replace("tools/tp701/TURBO.TPL", "/opt/tpdecomp/tools/tp701/TURBO.TPL");
    assert_ne!(text, moved);
    assert_eq!(find_matching_record(&patches(), "crt", &moved),
        Some(("crt.tpu.patch.1".into(), "crt.tpu.1".into())));
    let different = moved.replace("source_sha256 = 0", "source_sha256 = 1");
    assert_ne!(different, moved);
    assert!(find_matching_record(&patches(), "crt", &different).is_none());
}

#[test]
#[ignore = "requires stock Turbo Pascal 7.01 library"]
fn stock_patch_roundtrip() {
    let (paragraph, record, stock) = detected_patch();
    assert_eq!(paragraph, 0x1b4c);
    let directory = root().join(format!("build/tmp/native-stock-roundtrip-{}", std::process::id()));
    std::fs::create_dir_all(directory.parent().unwrap()).unwrap();
    std::fs::create_dir(&directory).unwrap();

    let (record_name, tpu_name, created) = record.write(&directory, &stock.bytes).unwrap();
    assert!(created);
    assert_eq!(record.write(&directory, &stock.bytes).unwrap(),
        (record_name.clone(), tpu_name.clone(), false));
    let mut moved = detected_patch().1;
    moved.source = Path::new("other/TURBO.TPL").into();
    assert_eq!(moved.write(&directory, &stock.bytes).unwrap(),
        (record_name.clone(), tpu_name.clone(), false));
    let mut actual: Vec<_> = std::fs::read_dir(&directory).unwrap()
        .map(|entry| entry.unwrap().file_name()).collect();
    actual.sort();
    let mut expected = [std::ffi::OsString::from(&record_name), std::ffi::OsString::from(&tpu_name)];
    expected.sort();
    assert_eq!(actual, expected);
    let record_path = directory.join(record_name);
    let tpu_path = directory.join(tpu_name);
    let patch = parse_stock_patch(&std::fs::read_to_string(&record_path).unwrap()).unwrap();
    assert_eq!(patch.unit, "Crt");
    assert_eq!(patch.spans.len(), 6);
    assert_eq!(patch.recreate(&stock.bytes).unwrap(), std::fs::read(&tpu_path).unwrap());
    assert!(parse_stock_patch("[patch]\nunit = Crt\n").is_err());
    std::fs::remove_file(record_path).unwrap();
    std::fs::remove_file(tpu_path).unwrap();
    std::fs::remove_dir(directory).unwrap();
}

#[test]
#[ignore = "requires stock Turbo Pascal 7.01 library"]
fn patch_cli_flags_and_refusal() {
    use std::fs;
    use std::process::Command;
    use std::time::Duration;

    let (paragraph, record, stock) = detected_patch();
    let directory = root().join(format!("build/tmp/native-stock-offer-{}", std::process::id()));
    fs::create_dir_all(directory.parent().unwrap()).unwrap();
    fs::create_dir(&directory).unwrap();
    let run = |accept, terminal, mut answer: &[u8]| {
        let mut diagnostics = Vec::new();
        let mut ticks = [100, 105].into_iter();
        let waited = record.offer(&directory, &stock.bytes, paragraph, accept, terminal,
            &mut answer, &mut diagnostics, || Duration::from_secs(ticks.next().unwrap())).unwrap();
        (waited, String::from_utf8(diagnostics).unwrap())
    };
    let record_path = directory.join("crt.tpu.patch.1");
    let tpu_path = directory.join("crt.tpu.1");
    let remove_pair = || {
        fs::remove_file(&record_path).unwrap();
        fs::remove_file(&tpu_path).unwrap();
    };
    assert!(run(Some(false), true, b"").1.contains("patch available"));
    assert_eq!(fs::read_dir(&directory).unwrap().count(), 0);
    assert!(run(None, false, b"").1.contains("-y records it"));
    assert_eq!(fs::read_dir(&directory).unwrap().count(), 0);
    for answer in [b"y\n".as_slice(), b"YES\n"] {
        run(None, true, answer);
        assert!(record_path.is_file());
        remove_pair();
    }
    assert!(!run(None, true, b"n\n").1.contains("patch available"));
    assert_eq!(run(None, true, b"y\n").0, Duration::from_secs(5));
    assert!(record_path.is_file());
    for accept in [Some(true), Some(false), None] {
        assert_eq!(run(accept, false, b"").1, "");
    }
    let mut names: Vec<_> = fs::read_dir(&directory).unwrap()
        .map(|entry| entry.unwrap().file_name()).collect();
    names.sort();
    assert_eq!(names, ["crt.tpu.1", "crt.tpu.patch.1"]);
    let conflict = Command::new(env!("CARGO_BIN_EXE_tpdecomp"))
        .arg(root().join("corpus/BOMBKI/BOMBKI.EXE"))
        .arg("-p").arg(directory.join("bundle")).args(["--yes", "--no"])
        .output().unwrap();
    assert!(!conflict.status.success());
    assert!(String::from_utf8(conflict.stderr).unwrap().contains("--yes and --no cannot be combined"));
    remove_pair();
    fs::remove_dir(directory).unwrap();
}

#[cfg(unix)]
#[test]
#[ignore = "requires stock Turbo Pascal 7.01 library"]
fn patch_offer_rejects_a_library_with_a_mismatched_pin() {
    use std::fs;
    use std::process::Command;

    let directory = root().join(format!("build/tmp/native-stock-pin-{}", std::process::id()));
    let compiler = directory.join("tools/tp70");
    fs::create_dir_all(&compiler).unwrap();
    // A 7.01 library installed as 7.0 matches the input but not its pin.
    fs::copy(root().join("tools/tp701/TURBO.TPL"), compiler.join("TURBO.TPL")).unwrap();
    fs::write(compiler.join("TPC.EXE"), b"fixture").unwrap();
    fs::write(directory.join("tpdecomp.ini"), b"").unwrap();
    let binary = directory.join("tpdecomp");
    fs::copy(env!("CARGO_BIN_EXE_tpdecomp"), &binary).unwrap();
    let run = |digest: &str| {
        fs::write(directory.join("tools/test.sha256"),
            format!("{digest} tools/tp70/TURBO.TPL\n{} tools/tp70/TPC.EXE\n", "0".repeat(64))).unwrap();
        let output = Command::new(&binary)
            .env_remove("TP70_DIR").env_remove("TP701_DIR")
            .arg("--yes").arg(root().join("corpus/OTCHLAN.EXE"))
            .arg("-p").arg(directory.join("project")).output().unwrap();
        assert!(!output.status.success());
        String::from_utf8(output.stderr).unwrap()
    };
    let patches = directory.join("tools/tp70.patches");

    let rejected = run(&"0".repeat(64));
    assert!(rejected.contains("patch skipped (Crt: toolchain file"), "{rejected}");
    assert!(!rejected.contains("patch recorded"), "{rejected}");
    assert!(!patches.exists());

    let accepted = run(&stock().sha256);
    assert!(accepted.contains("patch recorded: tp70.patches/crt.tpu.patch.1"), "{accepted}");
    assert!(patches.join("crt.tpu.patch.1").is_file());
    fs::remove_dir_all(directory).unwrap();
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
