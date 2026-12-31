use indexmap::IndexMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Mutex;
use tpdecomp_rs::emu::{compile_protected, CompileError};
use tpdecomp_rs::ne::{is_protected, rebuild, reconstruct_project};

const ROOT: &str = env!("CARGO_MANIFEST_DIR");
static SERIAL: Mutex<()> = Mutex::new(());

fn nasm() -> Option<PathBuf> {
    let local = Path::new(ROOT).join("tools/nasm/nasm");
    if local.is_file() {
        return Some(local);
    }
    match Command::new("nasm").arg("-v").output() {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            eprintln!("Skipping NE assembly test: NASM unavailable");
            None
        }
        result => {
            assert!(result.unwrap().status.success());
            Some("nasm".into())
        }
    }
}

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
            assert!(!files.binaries.contains_key("REBUILD.ASM"), "BPC {version}: {log:?}");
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
#[ignore = "local protected-mode corpus and NASM; run serially"]
fn protected_corpus_round_trip() {
    let _guard = SERIAL.lock().unwrap();
    if nasm().is_none() { return; }
    let root = Path::new(ROOT);
    for path in ["corpus/JAZZ.EXE", "tools/bp701/BPC.EXE"] {
        let path = root.join(path);
        if !path.is_file() { continue; }
        let raw = fs::read(&path).unwrap();
        let (mut files, _) = reconstruct_project(&raw, &path, &mut |_| {}).unwrap();
        let bytes = rebuild(root, &raw, &mut files, true, &mut |_| {}).unwrap().unwrap();
        assert!(bytes == raw, "{}: differing NE rebuild", path.display());
    }
}

#[test]
#[ignore = "BPC /CP, DOSBox-X or DOSEMU2 and NASM; run serially"]
fn multiunit_stack_data_and_imports_round_trip() {
    let _guard = SERIAL.lock().unwrap();
    if nasm().is_none() {
        return;
    }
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
        let result = rebuild(Path::new(ROOT), &raw, &mut files, true, &mut |_| {}).unwrap();
        assert!(result.as_ref() == Some(&raw), "BPC {version}: multiunit rebuild differs");
    }
}

#[test]
#[ignore = "standalone NASM; run serially"]
fn fallback_assembles_without_original_and_reflects_edits() {
    let _guard = SERIAL.lock().unwrap();
    let Some(nasm) = nasm() else { return };
    let root = Path::new(ROOT);
    // A single code segment with no Pascal startup or entry records.
    let mut raw = vec![0; 256];
    raw[..2].copy_from_slice(b"MZ");
    raw[24] = 64;
    raw[60] = 64;
    let h = &mut raw[64..];
    h[..2].copy_from_slice(b"NE");
    h[4] = 78;
    h[22] = 1;
    h[28] = 1;
    h[30] = 1;
    h[34] = 64;
    h[36] = 72;
    h[38] = 72;
    h[40] = 72;
    h[42] = 74;
    h[44] = 64 + 78;
    h[50] = 4;
    h[64] = 16;
    h[66] = 2;
    h[74..78].copy_from_slice(b"\x03RTM");
    raw.extend_from_slice(&[0x90, 0xcb]);
    let (mut files, _) = reconstruct_project(&raw, Path::new("SAMPLE.EXE"), &mut |_| {}).unwrap();
    let rebuilt = rebuild(root, &raw, &mut files, true, &mut |_| {}).unwrap();
    assert_eq!(rebuilt.as_ref(), Some(&raw));

    // Supply only the emitted assembly, includes and DOS stub to a fresh directory.
    let dir = root.join(format!("build/tmp/ne-standalone-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    for (name, bytes) in &files.binaries {
        if matches!(name.as_str(), "REBUILD.ASM" | "LOADER.BIN") || name.ends_with(".INC") {
            fs::write(dir.join(name), bytes).unwrap();
        }
    }
    let assemble = |output: &str| {
        let result = Command::new(&nasm)
            .current_dir(&dir)
            .env_remove("NASMENV")
            .args(["-f", "bin", "REBUILD.ASM", "-o", output])
            .output()
            .unwrap();
        assert!(result.status.success(), "{}", String::from_utf8_lossy(&result.stderr));
        fs::read(dir.join(output)).unwrap()
    };
    assert_eq!(assemble("FIRST.EXE"), raw);
    fs::remove_file(dir.join("FIRST.EXE")).unwrap();
    let include = dir.join("SEG0001.INC");
    let text = fs::read_to_string(&include).unwrap();
    fs::write(include, text.replacen("nop", "clc", 1)).unwrap();
    let changed = assemble("EDIT.EXE");
    fs::remove_dir_all(dir).unwrap();
    assert_ne!(changed, raw);
    raw[256] = 0xf8;
    assert_eq!(changed, raw);
}
