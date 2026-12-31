use indexmap::IndexMap;
use std::fs;
use std::path::Path;
use std::sync::Mutex;
use tpdecomp_rs::emu::{compile_protected, CompileError};
use tpdecomp_rs::ne::{is_protected, rebuild, reconstruct_project};

const ROOT: &str = env!("CARGO_MANIFEST_DIR");
static SERIAL: Mutex<()> = Mutex::new(());

fn compile(version: &str, sources: &[(&str, &str)]) -> Option<Vec<u8>> {
    let inputs: IndexMap<_, _> = sources
        .iter()
        .map(|&(name, text)| (name.to_owned(), text.to_owned()))
        .collect();
    match compile_protected(Path::new(ROOT), version, "TEST", &inputs) {
        Ok(raw) => {
            assert!(is_protected(&raw), "BPC {version} /CP");
            Some(raw)
        }
        Err(CompileError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => {
            eprintln!("Skipping BPC {version}: {e}");
            None
        }
        Err(e) => panic!("BPC {version} /CP: {e}"),
    }
}

#[test]
#[ignore = "BPC /CP and DOSBox-X or DOSEMU2; run serially"]
fn simple_program_rebuilds_from_pascal() {
    let _guard = SERIAL.lock().unwrap();
    for version in ["7.0", "7.01"] {
        for program in [
            "program Test; begin end.",
            "program Test; {$M 8192} {$D Description} begin WriteLn('Hello') end.",
            "program Test; procedure Foo; begin end; begin Foo end.",
        ] {
            let Some(raw) = compile(version, &[("TEST", program)]) else { break };
            let (mut files, _) = reconstruct_project(&raw, Path::new("RENAMED.EXE"), &mut |_| {}).unwrap();
            let mut log = Vec::new();
            let result = rebuild(Path::new(ROOT), &raw, &mut files, true, &mut |s| log.push(s.to_owned()));
            assert!(matches!(result, Ok(Some(ref bytes)) if bytes == &raw), "BPC {version}: {log:?}");
            assert!(!files.binaries.contains_key("PMBIND.TXT"), "BPC {version}: {log:?}");
            assert!(files.sources.contains_key("TEST.PAS"));
        }
    }
}

#[test]
#[ignore = "BPC /CP and DOSBox-X or DOSEMU2; run serially"]
fn packed_initializers_rebuild_from_separate_pascal_units() {
    let _guard = SERIAL.lock().unwrap();
    let sources = [
        ("ALPHA", "unit Alpha; interface procedure A; implementation
            procedure A; begin asm mov ax,11 end end; begin asm mov ax,111 end end."),
        ("BETA", "unit Beta; interface procedure B; implementation
            procedure B; begin asm mov ax,22 end end; begin asm mov ax,122 end end."),
        ("TEST", "program Test; uses Alpha,Beta; begin A; B end."),
    ];
    let Some(raw) = compile("7.01", &sources) else { return };
    let (mut files, _) = reconstruct_project(&raw, Path::new("TEST.EXE"), &mut |_| {}).unwrap();
    let mut log = Vec::new();
    let bytes = rebuild(Path::new(ROOT), &raw, &mut files, true, &mut |s| log.push(s.to_owned())).unwrap();
    assert!(bytes.as_ref() == Some(&raw) && files.binaries.contains_key("BUILD.BAT"), "{log:?}");
}

#[test]
#[ignore = "local protected-mode corpus and BPC 7.01; run serially"]
fn protected_corpus_round_trip() {
    let _guard = SERIAL.lock().unwrap();
    let root = Path::new(ROOT);
    let path = root.join("corpus/JAZZ.EXE");
    if !path.is_file() || !root.join("tools/bp701/BPC.EXE").exists() { return; }
    let raw = fs::read(&path).unwrap();
    let (mut files, _) = reconstruct_project(&raw, &path, &mut |_| {}).unwrap();
    let bytes = rebuild(root, &raw, &mut files, true, &mut |s| eprintln!("{s}")).unwrap().unwrap();
    assert!(bytes == raw, "{}: differing NE rebuild", path.display());
    assert!(files.sources.contains_key("PMLOADER.PAS"));
    assert_eq!(files.binaries.keys().filter(|n| n.ends_with(".BAT")).count(), 1);
    assert!(std::str::from_utf8(&files.binaries["BUILD.BAT"]).unwrap().contains("bpc /cp JAZZ.PAS"));
    let plan = std::str::from_utf8(&files.binaries["PMBIND.TXT"]).unwrap();
    assert!(!files.binaries.keys().any(|n| n.ends_with(".OBJ") || n.ends_with(".TPP")));
    assert!(!files.sources.values().any(|s| s.to_ascii_uppercase().contains("{$L ")));
    let mut routine_bytes = 0;
    let mut base = 0;
    for line in plan.lines() {
        let fields = line.split_whitespace().collect::<Vec<_>>();
        match fields.as_slice() {
            [_, _, _, size, _] => base = size.parse::<usize>().unwrap(),
            [src, _, len] if src.parse::<usize>().unwrap() < base => {
                routine_bytes += len.parse::<usize>().unwrap();
            }
            _ => {}
        }
    }
    assert!(routine_bytes >= 180000, "{routine_bytes} bytes from recovered routines");
    let listing = std::str::from_utf8(&files.binaries["LIFT.TSV"]).unwrap();
    let mut lifted = 0;
    let mut body = 0;
    for row in listing.lines().skip(1) {
        let fields = row.split('\t').collect::<Vec<_>>();
        body += fields[2].parse::<usize>().unwrap();
        lifted += fields[3].parse::<usize>().unwrap();
    }
    assert!(body >= 178172 && lifted * 2 >= body, "{lifted} Pascal bytes in {body} body bytes");
    for name in ["LIFT.TSV", "BPCMAP.TSV"] {
        assert!(std::str::from_utf8(&files.binaries[name]).unwrap().lines().count() >= 464, "{name}");
    }
}

#[test]
#[ignore = "BPC /CP and DOSBox-X or DOSEMU2; run serially"]
fn multiunit_stack_data_and_imports_round_trip() {
    let _guard = SERIAL.lock().unwrap();
    let sources = [
        ("STATE", "unit State; interface const Value: Word = $1234;
                   implementation begin Inc(Value) end."),
        ("REPORT", "unit Report; interface procedure Show;
                    implementation uses State;
                    procedure Show; begin WriteLn(Value) end; end."),
        ("TEST", "program Test; {$M 8192,0,655360} uses Report; begin Show; Show end."),
    ];
    for version in ["7.0", "7.01"] {
        let Some(raw) = compile(version, &sources) else {
            continue;
        };
        let ne = u32::from_le_bytes(raw[60..64].try_into().unwrap()) as usize;
        let word = |at: usize| u16::from_le_bytes([raw[at], raw[at + 1]]) as usize;
        let segment = |id: usize| ne + word(ne + 34) + 8 * (id - 1);
        let stack = segment(word(ne + 26));
        assert_eq!(word(stack), 0);
        assert_eq!(word(stack + 6), 8192);
        let data = segment(word(ne + 14));
        assert!(word(data) != 0 && word(data + 2) != 0);
        let mut imported = false;
        for id in 1..=word(ne + 28) {
            let row = segment(id);
            if word(row + 4) & 0x100 != 0 {
                let end = (word(row) << word(ne + 50)) + word(row + 2);
                imported |= (0..word(end)).any(|i| raw[end + 3 + 8 * i] == 1);
            }
        }
        assert!(imported, "BPC {version}: expected an ordinal import fixup");
        let (mut files, _) = reconstruct_project(&raw, Path::new("TEST.EXE"), &mut |_| {}).unwrap();
        let result = rebuild(Path::new(ROOT), &raw, &mut files, true, &mut |s| eprintln!("{s}")).unwrap();
        assert!(result.as_ref() == Some(&raw), "BPC {version}: multiunit rebuild differs");
    }
}

#[test]
#[ignore = "BPC /CP and DOSBox-X or DOSEMU2; run serially"]
fn skipped_verification_preserves_the_pascal_listing() {
    let _guard = SERIAL.lock().unwrap();
    let root = Path::new(ROOT);
    let Some(raw) = compile("7.01", &[("TEST", "program Test; begin end.")]) else { return };
    let (mut files, _) = reconstruct_project(&raw, Path::new("TEST.EXE"), &mut |_| {}).unwrap();
    let before = files.sources.clone();
    assert!(rebuild(root, &raw, &mut files, false, &mut |_| panic!()).unwrap().is_none());
    assert_eq!(files.sources, before);
    assert!(std::str::from_utf8(&files.binaries["BUILD.BAT"]).unwrap().contains("bpc /cp /m TEST.pas"));
}
