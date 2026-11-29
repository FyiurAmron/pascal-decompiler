use super::{compile_all, compiler_units_at, local_timestamp, read_tpu, verified_compiler_at,
    CompilerBuild, Path, TpuVersion};

#[test]
#[ignore = "requires installed Turbo Pascal 7.01 and a DOS emulator"]
fn printer_roundtrip_is_byte_perfect() {
    let raw = include_bytes!("../../corpus/TP701/TURBO.TPL/PRINTER.TPU");
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let path = Path::new("PRINTER.TPU");
    let unit = read_tpu(raw, TpuVersion::Tp70).unwrap();
    let timestamp = local_timestamp(unit.build_time.expect("original PRINTER stamp")).unwrap();
    let compiler = verified_compiler_at(root, "7.01").unwrap();
    let units = compiler_units_at(&compiler);
    let work_root = root.join("build/tmp");
    std::fs::create_dir_all(&work_root).unwrap();
    let source = crate::tpu_source::reconstruct_tpu(
        root, raw, path, &Default::default(), &Default::default(),
    ).unwrap();
    let output = compile_all(&CompilerBuild {
        compiler: &compiler, units: units.as_deref(), work_root: &work_root,
        sources: &[("PRINTER".into(), source)].into(), timeout: Some(45), objects: None,
        mtimes: &[("PRINTER".into(), timestamp)].into(),
    }, &Default::default()).unwrap();
    let rebuilt = output.get("PRINTER.TPU").unwrap_or_else(|| {
        let log = output.get("PRINTER.LOG").map(Vec::as_slice).unwrap_or_default();
        panic!("PRINTER.TPU was not compiled: {}", String::from_utf8_lossy(log));
    });
    assert!(rebuilt.as_slice() == raw, "PRINTER.TPU first differences: {:02X?}",
        raw.iter().zip(rebuilt).enumerate().filter(|(_, (a, b))| a != b).take(10).collect::<Vec<_>>());
}
