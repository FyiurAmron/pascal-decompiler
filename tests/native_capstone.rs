#![cfg(not(feature = "python"))]

use std::collections::{BTreeMap, BTreeSet};

use capstone::arch::x86::ArchMode;
use capstone::prelude::*;

#[path = "native_corpus/inputs.rs"]
#[allow(dead_code)]
mod inputs;

#[path = "native_corpus/live_decode.rs"]
mod live_decode;

fn decode_hex(text: &str) -> Vec<u8> {
    assert_eq!(text.len() % 2, 0);
    (0..text.len()).step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap()).collect()
}

#[test]
fn s6_ids_match_known_values() {
    use tpdecomp_rs::s6::disassemble_rs;

    let pinned: BTreeMap<_, _> = include_str!("../tpdecomp/src/s6-mnemonic-ids.txt").lines().skip(1)
        .map(|row| {
            let (id, name) = row.split_once('\t').unwrap();
            (name, id.parse::<i64>().unwrap())
        }).collect();
    for (raw, name, id) in [
        (b"\xb8\x01\x00".as_slice(), "mov", 460),
        (b"\x50".as_slice(), "push", 609),
        (b"\xe8\x00\x00".as_slice(), "call", 62),
        (b"\xc3".as_slice(), "ret", 633),
        (b"\x90".as_slice(), "nop", 510),
        (b"\x0f\xb2\x06\x00\x10".as_slice(), "lss", 354),
        (b"\x0f\x90\xc0".as_slice(), "seto", 670),
    ] {
        let instructions = disassemble_rs(raw, 0, &Default::default());
        assert_eq!((instructions[0].mnemonic.as_str(), instructions[0].id), (name, id));
        assert_eq!(pinned[name], id);
    }
    for dead in ["db", "cbw", "cwd", "pusha", "rep", "repne", "retn", "lret", "iretd"] {
        assert!(!pinned.contains_key(dead), "{dead}");
    }
}

#[test]
fn s6_id_derivation() {
    use tpdecomp_rs::s6::MInsn;

    for (raw, mnemonic, operand, explicit, expected) in [
        (0x90, "nop", "", None, 510),
        (0x90, "nop", "", Some(7), 7),
        (0x00, "db", "00h", None, 0),
        (0x98, "cbw", "", None, 0),
        (0x90, "", "", None, 0),
    ] {
        assert_eq!(MInsn::from_text(0, vec![raw], mnemonic, operand, explicit).id, expected);
    }
}

#[test]
fn disassemble_memoizes_shared_objects() {
    use std::sync::Arc;
    use tpdecomp_rs::s6::disassemble_shared;

    let code = b"\x90\x90";
    let mut first = disassemble_shared(code, 0, &Default::default());
    let second = disassemble_shared(code, 0, &Default::default());
    assert_eq!(first, second);
    assert!(first.iter().zip(&second).all(|(a, b)| Arc::ptr_eq(a, b)));
    first.push(Arc::clone(&second[0]));
    assert_eq!(disassemble_shared(code, 0, &Default::default()).len(), 2);
}

#[test]
fn s6_has_pfx_twin() {
    use tpdecomp_rs::span::has_pfx;

    if let Some(path) = std::env::var_os("TPDECOMP_TEST_NATIVE_ORACLE") {
        type Case = (Vec<u8>, Vec<u8>, bool);
        let cases: Vec<Case> = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        assert_eq!(cases.len(), 108);
        for (raw, wanted, expected) in cases {
            assert_eq!(has_pfx(&raw, &wanted), expected, "{raw:02x?}, {wanted:02x?}");
        }
        return;
    }

    for first in [0xf0, 0xf2, 0xf3, 0x26, 0x04, 0x90] {
        for second in [0xf0, 0x01, 0xa4] {
            for third in [0x00, 0xf0] {
                for wanted in [0xf0, 0xf2, 0xf3] {
                    let first_is_prefix = matches!(first, 0xf0 | 0xf2 | 0xf3 | 0x26);
                    let expected = first == wanted || first_is_prefix && second == 0xf0
                        && (second == wanted || third == wanted);
                    let raw = [first, second, third];
                    assert_eq!(has_pfx(&raw, &[wanted]), expected, "{raw:02x?}, {wanted:02x}");
                }
            }
        }
    }
}

#[test]
fn s6_prefix_guard_table() {
    let optional_hex = |text: &str| if text == "-" { Vec::new() } else { decode_hex(text) };
    let rows: BTreeMap<u32, _> = include_str!("fixtures/s6-prefix-guard.txt").lines()
        .filter(|row| !row.starts_with('#')).map(|row| {
            let cols: Vec<_> = row.split_whitespace().collect();
            (cols[0].parse().unwrap(), (optional_hex(cols[1]), optional_hex(cols[2])))
        }).collect();
    let mut missing: BTreeSet<_> = rows.iter().filter(|(_, (_, code))| code.is_empty())
        .map(|(&id, _)| id).collect();
    let mut sample = BTreeMap::new();
    let mut sweep = Capstone::new().x86().mode(ArchMode::Mode16).build().unwrap();
    sweep.set_skipdata(true).unwrap();
    for raw in [
        include_bytes!("../corpus/BOMBKI/BOMBKI.EXE").as_slice(),
        include_bytes!("../corpus/DIGIWARR.EXE").as_slice(),
        include_bytes!("../corpus/OTCHLAN.EXE").as_slice(),
    ] {
        let mut insns = sweep.disasm_iter(raw, 0).unwrap();
        while let Some(insn) = insns.next() {
            if missing.remove(&insn.id().0) {
                sample.insert(insn.id().0, insn.bytes().to_vec());
            }
            if missing.is_empty() {
                break;
            }
        }
        if missing.is_empty() {
            break;
        }
    }
    assert!(missing.is_empty(), "{missing:?}");

    let decoder = Capstone::new().x86().mode(ArchMode::Mode16).build().unwrap();
    for (id, (guarded, hand)) in rows {
        let raw = if hand.is_empty() { &sample[&id] } else { &hand };
        let base = decoder.disasm_all(raw, 0).unwrap();
        let base = base.iter().next().unwrap();
        assert_eq!(base.id().0, id, "{raw:02x?}");
        let prefixes = if guarded.is_empty() { &[0xf0, 0xf2, 0xf3] } else { guarded.as_slice() };
        for &prefix in prefixes {
            let prefixed = [&[prefix], raw.as_slice()].concat();
            let got = decoder.disasm_all(&prefixed, 0).unwrap();
            if guarded.is_empty() {
                assert!(got.iter().next().is_none_or(|insn| {
                    insn.id().0 != id || insn.mnemonic() == base.mnemonic()
                }), "{id} at {prefixed:02x?}");
            } else {
                let got = got.iter().next().unwrap_or_else(|| panic!("{id} at {prefixed:02x?}"));
                assert_eq!(got.id().0, id, "{prefixed:02x?}");
                assert_ne!(got.mnemonic(), base.mnemonic(), "{prefixed:02x?}");
            }
        }
    }
}

#[test]
fn s6_map_matches_live_capstone() {
    use std::{fs, path::Path};

    let pinned: BTreeMap<&str, u32> = include_str!("../tpdecomp/src/s6-mnemonic-ids.txt").lines().skip(1)
        .map(|row| {
            let (id, mnemonic) = row.split_once('\t').unwrap();
            (mnemonic, id.parse().unwrap())
        }).collect();
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("corpus");
    let mut paths: Vec<_> = fs::read_dir(root.join("BOMBKI")).unwrap().map(|entry| entry.unwrap().path())
        .filter(|path| !path.file_name().unwrap().to_string_lossy().starts_with('.'))
        .chain(fs::read_dir(root).unwrap().map(|entry| entry.unwrap().path())
            .filter(|path| !path.file_name().unwrap().to_string_lossy().starts_with('.')
                && path.extension().is_some_and(|ext| ext == "EXE")))
        .collect();
    assert!(!paths.is_empty());
    paths.sort_unstable();
    let mut capstone = Capstone::new().x86().mode(ArchMode::Mode16).build().unwrap();
    capstone.set_skipdata(true).unwrap();
    let mut seen = BTreeMap::<String, BTreeSet<u32>>::new();
    for path in paths {
        let Ok(raw) = fs::read(path) else { continue };
        let mut insns = capstone.disasm_iter(&raw, 0).unwrap();
        while let Some(insn) = insns.next() {
            if insn.id().0 != 0 {
                seen.entry(insn.mnemonic().unwrap().to_owned()).or_default().insert(insn.id().0);
            }
        }
    }
    assert!(!seen.is_empty());
    for (name, ids) in seen {
        assert_eq!(ids.len(), 1, "{name}: {ids:?}");
        assert_eq!(pinned.get(name.as_str()), ids.first(), "{name}");
    }
    for (raw, name, id) in [
        (b"\x0f\xb2\x06\x00\x10".as_slice(), "lss", 354),
        (b"\x0f\x90\xc0".as_slice(), "seto", 670),
    ] {
        let decoded = capstone.disasm_all(raw, 0).unwrap();
        let first = decoded.iter().next().unwrap();
        assert_eq!((first.mnemonic().unwrap(), first.id().0), (name, id));
        assert_eq!(pinned[name], id);
    }
}

#[test]
fn s6_digiwarr_buffers_match() {
    use tpdecomp_rs::s6::disassemble_rs;

    if live_decode::check(101, false) {
        return;
    }

    let fixture = miniz_oxide::inflate::decompress_to_vec_zlib_with_limit(
        include_bytes!("fixtures/s6-digiwarr-buffers.txt.zlib"), 32 * 1024 * 1024,
    ).unwrap();
    let text = std::str::from_utf8(&fixture).unwrap();
    let mut checked = 0;
    for row in text.lines().skip(1) {
        let fields: Vec<_> = row.split('\t').collect();
        let [base, relocations, raw, count, digest] = fields[..] else {
            panic!("malformed disassembly fixture");
        };
        let relocations = relocations.split(',').filter(|offset| *offset != "-")
            .map(|offset| offset.parse().unwrap()).collect();
        let actual = disassemble_rs(&decode_hex(raw), base.parse().unwrap(), &relocations);
        assert_eq!(actual.len(), count.parse::<usize>().unwrap(), "buffer {checked}");
        assert_eq!(inputs::instruction_digest(&actual), digest, "buffer {checked}");
        checked += 1;
    }
    assert!(checked > 100);
}
