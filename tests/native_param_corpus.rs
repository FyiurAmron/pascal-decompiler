#![cfg(not(feature = "python"))]

use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::LazyLock;

use tpdecomp_rs::emu::{compile_make, compiler_units_at, verified_compiler_at, CompilerBuild};
use tpdecomp_rs::mz::{parse_mz_bytes, Mz};
use tpdecomp_rs::s6::{disassemble_rs, MInsn};

const ORDER: [&str; 28] = [
    "VB", "VI", "VW", "VL", "VR", "VB2", "VC", "WV", "WL", "WS", "VS", "VS20", "PM",
    "FB", "FW", "FL", "FR", "FS", "FS2", "FP", "FFar", "FFarF", "LP", "Inner", "Outer",
    "PC", "PU", "main",
];

struct Corpus {
    image: Mz,
    bodies: HashMap<&'static str, Vec<MInsn>>,
    main: Vec<MInsn>,
}

impl Corpus {
    fn code(&self) -> &[u8] {
        &self.image.image[self.image.cs as usize * 16..]
    }

    fn raw(&self, name: &str) -> Vec<u8> {
        self.bodies[name].iter().flat_map(|insn| insn.raw.iter().copied()).collect()
    }
}

// Both cases inspect one live compile of the same fixture as the Python tests.
static PARAM: LazyLock<Corpus> = LazyLock::new(|| {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let compiler = verified_compiler_at(root, "7.01").unwrap();
    let units = compiler_units_at(&compiler);
    let sources = [("PARAM".into(), include_str!("fixtures/PARAM.PAS").into())].into();
    let files = compile_make(&CompilerBuild {
        compiler: &compiler, units: units.as_deref(), work_root: &root.join("build/tmp"),
        sources: &sources, timeout: Some(30), objects: None, mtimes: &Default::default(),
    }, "PARAM").unwrap();
    let exe = files.get("PARAM.EXE").unwrap_or_else(|| panic!("PARAM did not compile: {:?}", files.get("PARAM.LOG")));
    let image = parse_mz_bytes(exe).unwrap();
    let code = &image.image[image.cs as usize * 16..];
    let starts: Vec<_> = code.windows(3).enumerate()
        .filter_map(|(offset, bytes)| (bytes == b"\x55\x89\xe5").then_some(offset)).collect();
    assert_eq!(starts.len(), 28);
    let mut bodies = HashMap::new();
    let mut main = Vec::new();
    // TPC emits FS2 before FP, and the nested callee before its parent.
    let ends = starts.iter().copied().skip(1).chain(std::iter::once(code.len()));
    for ((start, end), name) in starts.iter().copied().zip(ends).zip(ORDER) {
        let mut insns = disassemble_rs(&code[start..end], start as i64, &HashSet::new());
        if name == "main" {
            main.clone_from(&insns);
        }
        if let Some(ret) = insns.iter().position(|insn| matches!(insn.mnemonic.as_str(), "ret" | "retf" | "lret" | "iret")) {
            insns.truncate(ret + 1);
        }
        bodies.insert(name, insns);
    }
    Corpus { image, bodies, main }
});

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|bytes| bytes == needle)
}

#[test]
#[ignore = "requires Turbo Pascal 7.01 and a DOS emulator"]
fn param_corpus_pins_prologue_epilogue_call_bytes() {
    // Routine, return mnemonic, return immediate, frame allocation.
    for (name, mnemonic, ret, frame) in [
        ("VB", "ret", Some(2), None), ("VI", "ret", Some(2), None),
        ("VW", "ret", Some(2), None), ("VL", "ret", Some(4), None),
        ("VR", "ret", Some(6), None), ("VB2", "ret", Some(2), None),
        ("VC", "ret", Some(2), None), ("WV", "ret", Some(4), None),
        ("WL", "ret", Some(4), None), ("WS", "ret", Some(4), None),
        ("VS", "ret", Some(4), Some(0x100_u16)), ("VS20", "ret", Some(4), Some(0x16)),
        ("PM", "ret", Some(0xC), Some(0x100)), ("FB", "ret", None, Some(2)),
        ("FW", "ret", None, Some(2)), ("FL", "ret", None, Some(4)),
        ("FR", "ret", None, Some(6)), ("FS", "ret", None, None),
        ("FP", "ret", None, Some(4)), ("FS2", "ret", Some(2), None),
        ("FFar", "retf", Some(6), None), ("FFarF", "retf", Some(2), Some(4)),
        ("LP", "ret", Some(4), Some(4)), ("Inner", "ret", Some(4), None),
        ("Outer", "ret", Some(2), None), ("PC", "ret", Some(2), None),
        ("PU", "ret", Some(4), None),
    ] {
        let tail = PARAM.bodies[name].last().unwrap();
        assert_eq!(tail.mnemonic, mnemonic, "{name}: {}", tail.text());
        match ret {
            None => {
                assert_eq!(tail.raw, b"\xc3", "{name}");
                assert_eq!(tail.text(), "ret", "{name}");
            }
            Some(imm) => {
                assert_eq!(tail.raw[0], if mnemonic == "retf" { 0xCA } else { 0xC2 }, "{name}");
                assert_eq!(u16::from_le_bytes(tail.raw[1..3].try_into().unwrap()), imm, "{name}");
            }
        }
        let raw = PARAM.raw(name);
        if let Some(frame) = frame {
            let width = if frame < 256 { 1 } else { 2 };
            assert!(contains(&raw, &frame.to_le_bytes()[..width]), "{name}: ${frame:X}");
        } else {
            assert!(!contains(&raw, b"\x83\xec") && !contains(&raw, b"\x81\xec"), "{name}: unexpected sub sp");
        }
    }
    for (name, bytes) in [
        ("VS", b"\x8d\xbe\x00\xff".as_slice()), ("VS", b"\xc5\x76\x04"),
        ("VS", b"\xac\xaa\x91\x30\xed\xf3\xa4"), ("VS20", b"\x3c\x14\x72\x02\xb0\x14"),
        ("FS", b"\xc4\x7e\x04"), ("FS2", b"\xc4\x7e\x06"),
        ("FS2", b"\x83\x7e\x04\x00"), ("FFar", b"\x8b\x46\x0a"), ("FFar", b"\xc4\x7e\x06"),
        ("Inner", b"\x36\x8b\x45\x04"), ("Outer", b"\xff\x76\x04\x55"),
    ] {
        assert!(contains(&PARAM.raw(name), bytes), "{name}: {bytes:02X?}");
    }
    let main = PARAM.raw("main");
    assert!(main.iter().filter(|&&byte| byte == 0x0E).count() >= 2);
    assert!(!contains(&main, b"\x83\xc4"));
    let end = PARAM.bodies["main"][0].addr as usize + 0x120;
    let code = PARAM.code();
    assert!(!contains(&code[..end.min(code.len())], b"\x83\xc4"));
    assert!(PARAM.bodies["Inner"][0].addr < PARAM.bodies["Outer"][0].addr);
}

#[test]
#[ignore = "requires Turbo Pascal 7.01 and a DOS emulator"]
fn param_recovery_matches_declared_signatures() {
    use tpdecomp_rs::param_recovery::recover_parameters;

    let system = tpdecomp_rs::exe::decode_main(&PARAM.image).system_segment.unwrap();
    let (_, end) = PARAM.image.relocation_segment_ranges().into_iter()
        .find(|&(start, _)| start == system).unwrap();
    let helpers = tpdecomp_rs::helpers::shape_offsets(&PARAM.image.image[(system * 16) as usize..(end * 16) as usize])
        .into_iter().map(|(offset, shape)| (offset, shape.name)).collect();
    // The typed API needs only the LongInt entries of the reference variable map.
    let long_globals = [0x54].into();
    let entries: HashMap<_, _> = ORDER.iter().copied().filter(|&name| name != "main")
        .map(|name| (PARAM.bodies[name][0].addr, name)).collect();
    let mut pushes = HashMap::<_, Vec<_>>::new();
    // Count the same 40-instruction, flow-bounded caller window as the reference.
    let flow = [
        "call", "lcall", "jmp", "ja", "jae", "jb", "jbe", "jc", "je", "jg", "jge", "jl",
        "jle", "jna", "jnae", "jnb", "jnbe", "jnc", "jne", "jng", "jnge", "jnl", "jnle",
        "jno", "jnp", "jns", "jnz", "jo", "jp", "jpe", "jpo", "js", "jz", "loop", "loope",
        "loopne", "ret", "retf", "lret", "iret",
    ];
    for (index, call) in PARAM.main.iter().enumerate().filter(|(_, insn)| insn.mnemonic == "call") {
        let Some(name) = call.branch_target.and_then(|target| entries.get(&target).copied()) else { continue };
        let far = PARAM.bodies[name].last().unwrap().mnemonic == "retf";
        let before = &PARAM.main[..index];
        let words = before.iter().rev().take(40).take_while(|insn| !flow.contains(&insn.mnemonic.as_str()))
            .filter(|insn| insn.mnemonic == "push").count() as i64;
        let saved_cs = far && before.last().is_some_and(|insn| insn.text() == "push cs");
        pushes.entry(name).or_default().push(2 * (words - i64::from(saved_cs)));
    }

    // Offset, width, var, type, string capacity, static link, hidden result.
    type Slot = (i64, i64, bool, &'static str, Option<i64>, bool, bool);
    let expected: [(&str, &[Slot]); 27] = [
        ("VB", &[(4, 2, false, "Byte", None, false, false)]),
        ("VI", &[(4, 2, false, "Word", None, false, false)]),
        ("VW", &[(4, 2, false, "Word", None, false, false)]),
        ("VL", &[(4, 4, false, "LongInt", None, false, false)]),
        ("VR", &[(4, 6, false, "Real", None, false, false)]),
        ("VB2", &[(4, 2, false, "Boolean", None, false, false)]),
        ("VC", &[(4, 2, false, "Char", None, false, false)]),
        ("WV", &[(4, 4, true, "Word", None, false, false)]),
        ("WL", &[(4, 4, true, "LongInt", None, false, false)]),
        ("WS", &[(4, 4, true, "string", None, false, false)]),
        ("VS", &[(4, 4, false, "string", None, false, false)]),
        ("VS20", &[(4, 4, false, "string", Some(20), false, false)]),
        ("PM", &[(14, 2, false, "Word", None, false, false),
                 (12, 2, false, "Word", None, false, false),
                 (8, 4, true, "LongInt", None, false, false),
                 (4, 4, false, "string", None, false, false)]),
        ("FB", &[]), ("FW", &[]), ("FL", &[]), ("FR", &[]), ("FP", &[]),
        ("FS", &[(4, 4, false, "string", None, false, true)]),
        ("FS2", &[(6, 4, false, "string", None, false, true),
                  (4, 2, false, "Word", None, false, false)]),
        ("FFar", &[(10, 2, false, "Word", None, false, false),
                   (6, 4, true, "LongInt", None, false, false)]),
        ("FFarF", &[(6, 2, false, "Integer", None, false, false)]),
        ("LP", &[(6, 2, false, "Word", None, false, false),
                 (4, 2, false, "Byte", None, false, false)]),
        ("Inner", &[(6, 2, false, "Word", None, false, false),
                    (4, 2, false, "Word", None, false, false)]),
        ("Outer", &[(4, 2, false, "Word", None, false, false)]),
        ("PC", &[(4, 2, false, "Word", None, false, false)]),
        ("PU", &[(4, 4, true, "Word", None, false, false)]),
    ];
    for (name, want) in expected {
        let insns = &PARAM.bodies[name];
        let tail = insns.last().unwrap();
        let ret = if let [_, low, high] = tail.raw.as_slice() {
            i64::from(u16::from_le_bytes([*low, *high]))
        } else {
            0
        };
        let end = insns.partition_point(|insn| insn.addr < tail.addr - 1);
        let (slots, reason) = recover_parameters(
            &insns[2..end], ret, tail.mnemonic == "retf", pushes.get(name).map_or(&[], Vec::as_slice),
            &long_globals, &helpers, &[],
        ).unwrap_or_else(|reason| panic!("{name}: {reason}"));
        let got: Vec<_> = slots.iter().map(|slot| {
            (slot.offset, slot.size, slot.is_var, slot.typename.as_str(), slot.capacity, slot.is_link, slot.is_result)
        }).collect();
        assert_eq!(got, want, "{name}: {reason}");
    }
}
