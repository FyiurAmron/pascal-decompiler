//! Byte-level classification shared by Rust callers and the Python API.

#[cfg_attr(feature = "python", pyo3::pyclass(module = "tpdecomp.tpdecomp_rs"))]
#[derive(Debug, Clone)]
pub struct Artifact {
    pub kind: String,
    pub version: Option<String>,
    pub verified: bool,
    pub detail: String,
}

pub const TP70_EXE_SIGNATURE: &[u8] = b"Portions Copyright (c) 1983,92 Borland";

/// Identify the System build from its stack-check and long-shift helper forms.
pub fn detect_exe_build(raw: &[u8]) -> Option<&'static str> {
    if detect_default(raw)?.version.as_deref() != Some("7.0") {
        return None;
    }
    let image = crate::mz::parse_mz_bytes(raw).ok()?;
    let main = crate::exe::decode_main(&image);
    let system = main.system_segment?;
    let stackcheck = stackcheck_offset(&main, system);
    if stackcheck == Some(0x03C0) {
        return Some("BPL70N16");
    }
    let (code, start) = system_code(&image, system)?;
    shift_helper_form(code, start).or_else(|| (stackcheck == Some(0x02CD)).then_some("7.0/7.01"))
}

fn stackcheck_offset(main: &crate::exe::MainCode, system: i64) -> Option<i64> {
    use std::collections::{HashMap, HashSet};
    use crate::x86_ids::X86_INS_LCALL;

    let split = crate::exe::split_main(&main.instructions, true)?;
    let prefix = crate::exe::pre_entry_layout(&main.pre_entry, &main.pre_entry_relocs);
    let code: HashMap<_, _> = main.instructions[..split.body.end].iter()
        .chain(prefix.verified_instructions()).map(|insn| (insn.addr, insn)).collect();
    let checks: HashSet<_> = code.values().filter_map(|insn| {
        let (target, offset) = insn.far_call?;
        (insn.id == X86_INS_LCALL && target == system
            && [(5, "push bp"), (4, "mov bp, sp"), (2, "xor ax, ax")].iter().all(|&(back, text)| {
                code.get(&(insn.addr - back)).is_some_and(|insn| insn.text() == text)
            })).then_some(offset)
    }).collect();
    if checks.len() == 1 { checks.into_iter().next() } else { None }
}

fn system_code(image: &crate::mz::Mz, system: i64) -> Option<(&[u8], i64)> {
    let (_, end) = image.relocation_segment_ranges().into_iter().find(|&(start, _)| start == system)?;
    let start = system * 16;
    let code = image.image.get(start as usize..(end as usize * 16).min(image.image.len()))?;
    Some((code, start))
}

fn shift_helper_form(code: &[u8], start: i64) -> Option<&'static str> {
    use std::collections::HashSet;
    use crate::x86_ids::{X86_INS_IRET, X86_INS_JB, X86_INS_RET, X86_INS_RETF};

    let insns = crate::s6::disassemble_rs(code, start, &HashSet::new());
    let mut votes = HashSet::new();
    for (index, pair) in insns.windows(2).enumerate() {
        let [compare, jump] = pair else { continue };
        if !matches!(compare.raw.as_slice(), [0x80, 0x3E, _, _, 0x02])
            || jump.id != X86_INS_JB || crate::span::has_pfx(&jump.raw, b"\xf2")
        {
            continue;
        }
        let mut body = Vec::new();
        let mut terminated = false;
        for insn in insns.iter().skip(index + 2).take(16) {
            body.push(insn.mnemonic.as_str());
            if insn.id == X86_INS_RET && !crate::span::has_pfx(&insn.raw, b"\xf2\xf3")
                || insn.id == X86_INS_RETF && !crate::span::has_pfx(&insn.raw, b"\xf2")
                || insn.id == X86_INS_IRET
            {
                terminated = true;
                break;
            }
        }
        if body.len() == 16 && !terminated
            || !body.last().is_some_and(|&name| matches!(name, "ret" | "retf" | "iret"))
            || body.iter().any(|&name| matches!(name, "imul" | "idiv"))
        {
            continue;
        }
        if body.iter().any(|&name| matches!(name, "shld" | "shrd")) {
            votes.insert("7.0");
        } else if body.iter().any(|&name| matches!(name, "shl" | "shr")) {
            votes.insert("7.01");
        }
    }
    if votes.len() == 1 { votes.into_iter().next() } else { None }
}

#[cfg(all(test, not(feature = "python")))]
mod native_build_detection {
    use super::*;

    #[test]
    fn detect_build_matches_sample_exes() {
        for (raw, offset, form) in [
            (include_bytes!("../../corpus/BOMBKI/BOMBKI.EXE").as_slice(), 0x2cd, Some("7.01")),
            (include_bytes!("../../corpus/OTCHLAN.EXE").as_slice(), 0x530, None),
        ] {
            let image = crate::mz::parse_mz_bytes(raw).unwrap();
            let main = crate::exe::decode_main(&image);
            let system = main.system_segment.unwrap();
            assert_eq!(stackcheck_offset(&main, system), Some(offset));
            let (code, start) = system_code(&image, system).unwrap();
            assert_eq!(shift_helper_form(code, start), form);
            assert_eq!(detect_exe_build(raw), form);
        }
    }
}

/// Derive a Pascal identifier that also fits the compiler's DOS filename stem.
pub fn pascal_identifier(path: &std::path::Path, digit_prefix: char, fallback: &str) -> String {
    let mut stem: String = path.file_stem().unwrap_or_default().to_string_lossy().chars()
        .map(|ch| if ch.is_ascii_alphanumeric() || ch == '_' { ch } else { '_' }).collect();
    if stem.is_empty() {
        return fallback.into();
    }
    if stem.as_bytes()[0].is_ascii_digit() {
        stem.insert(0, digit_prefix);
    }
    // A reserved word is a valid file name, but not an identifier.
    if !crate::tpu_match::usable(&stem) && crate::tpu_match::usable(&format!("{digit_prefix}{stem}")) {
        stem.insert(0, digit_prefix);
    }
    let stem = &stem[..stem.len().min(8)];
    stem[..1].to_ascii_uppercase() + &stem[1..].to_ascii_lowercase()
}

/// Classify an input using the bundled Turbo Pascal signatures.
pub fn detect_default(data: &[u8]) -> Option<Artifact> {
    let mut artifact = detect(
        data,
        &[(TP70_EXE_SIGNATURE.to_vec(), "7.0".into())],
        b"Runtime error ",
        &[(b'Q', "7.0".into(), true), (b'6', "5.5".into(), true), (b'5', "5.0".into(), true)],
    )?;
    if artifact.kind == "exe" && artifact.version.as_deref() == Some("5.5") {
        if let Some(evidence) = tp50_evidence(data) {
            artifact.version = Some("5.0".into());
            artifact.detail = format!("heuristic: no Borland copyright, {evidence}");
        }
    }
    Some(artifact)
}

/// Find a feature of TP 5.0 links that TP 5.5 does not produce. An input
/// without any of them can still come from TP 5.0.
fn tp50_evidence(raw: &[u8]) -> Option<&'static str> {
    // GetMem stores its result through a var pointer and returns with RETF 6,
    // followed by run-time error 203. TP 5.5 returns the pointer in DX:AX.
    const GETMEM: &[u8] = b"\xc4\x7e\x08\x26\x89\x0d\x26\x89\x5d\x02\x5d\xca\x06\x00\x5d\xb8\xcb\x00\xe9";
    let image = crate::mz::parse_mz_bytes(raw).ok()?;
    let code = &image.image;
    let word = |at: usize| Some(usize::from(u16::from_le_bytes([*code.get(at)?, *code.get(at + 1)?])));
    let entry = usize::try_from(image.cs * 16 + image.ip).ok()?;
    if *code.get(entry)? != 0x9A {
        return None;
    }
    let start = word(entry + 3)? * 16 + word(entry + 1)?;
    // mov dx, seg data; mov ds, dx; mov [PrefixSeg], es
    let [0xBA, _, _, 0x8E, 0xDA, 0x8C, 0x06, ..] = code.get(start..)? else { return None };
    if memchr::memmem::find(&code[start..], GETMEM).is_some() {
        return Some("GetMem with a var pointer");
    }
    // TP 5.5 reserves a zero word before the first typed constant.
    if word(word(start + 1)? * 16).is_some_and(|first| first != 0) {
        return Some("initialized data at DS:0000h");
    }
    (word(start + 7)? == 0x30).then_some("PrefixSeg at DS:0030h")
}

#[cfg(all(test, not(feature = "python")))]
mod legacy_version_tests {
    use super::detect_default;

    #[test]
    fn system_startup_separates_5_0_from_5_5() {
        let version = |raw: &[u8]| detect_default(raw).unwrap().version;
        let bubble = include_bytes!("../../corpus/BUBBLE.EXE");
        assert_eq!(version(bubble).as_deref(), Some("5.0"));
        assert!(detect_default(bubble).unwrap().detail.starts_with("heuristic:"));
        for raw in [&include_bytes!("../../tests/fixtures/tp55/EMPTY.EXE")[..],
            include_bytes!("../../tests/fixtures/tp55/HELLO.EXE")]
        {
            assert_eq!(version(raw).as_deref(), Some("5.5"));
        }
        assert_eq!(version(include_bytes!("../../corpus/DIGIWARR.EXE")).as_deref(), Some("7.0"));
        // Each feature is enough on its own. Without any, the version stays
        // at the broader heuristic.
        let mut other = bubble.to_vec();
        let getmem = memchr::memmem::find(&other, b"\x5d\xca\x06\x00\x5d\xb8\xcb\x00").unwrap();
        other[getmem + 6] ^= 1;
        assert!(detect_default(&other).unwrap().detail.ends_with("DS:0000h"));
        let image = crate::mz::parse_mz_bytes(bubble).unwrap();
        let header = usize::from(u16::from_le_bytes([bubble[8], bubble[9]])) * 16;
        let data = image.reloc_targets().into_iter().max().unwrap() as usize * 16;
        other[header + data..header + data + 2].fill(0);
        assert_eq!(version(&other).as_deref(), Some("5.5"));
    }
}

fn bytes_repr(bytes: &[u8]) -> String {
    let quote = if bytes.contains(&b'\'') && !bytes.contains(&b'"') {
        '"'
    } else {
        '\''
    };
    let mut text = format!("b{quote}");
    for &byte in bytes {
        match byte {
            b'\t' => text.push_str("\\t"),
            b'\n' => text.push_str("\\n"),
            b'\r' => text.push_str("\\r"),
            b'\\' => text.push_str("\\\\"),
            byte if char::from(byte) == quote => {
                text.push('\\');
                text.push(quote);
            }
            b' '..=b'~' => text.push(char::from(byte)),
            byte => text.push_str(&format!("\\x{byte:02x}")),
        }
    }
    text.push(quote);
    text
}

pub fn detect(
    data: &[u8],
    exe_sigs: &[(Vec<u8>, String)],
    runtime_mark: &[u8],
    tpu_versions: &[(u8, String, bool)],
) -> Option<Artifact> {
    if let Some(rest) = data.strip_prefix(b"TPU") {
        if let Some((byte, version, verified)) = tpu_versions.iter()
            .find(|(byte, _, _)| rest.first() == Some(byte))
        {
            return Some(Artifact {
                kind: "tpu".into(),
                version: Some(version.clone()),
                verified: *verified,
                detail: format!("magic TPU{}", char::from(*byte)),
            });
        }
        return Some(Artifact {
            kind: "tpu".into(),
            version: None,
            verified: false,
            detail: format!("unknown TPU magic {}", bytes_repr(&data[..data.len().min(4)])),
        });
    }
    if !data.starts_with(b"MZ") && !data.starts_with(b"ZM") {
        return None;
    }
    let contains = |marker: &[u8]| memchr::memmem::find(data, marker).is_some();
    let (version, detail) = if let Some((sig, version)) =
        exe_sigs.iter().find(|(sig, _)| contains(sig))
    {
        (Some(version.clone()), sig.iter().copied().map(char::from).collect())
    } else if contains(runtime_mark) && !contains(b"Borland") {
        (Some("5.5".into()), "heuristic: Runtime error text, no Borland copyright".into())
    } else {
        (None, "MZ executable without a known Borland signature".into())
    };
    Some(Artifact {
        kind: "exe".into(),
        verified: version.is_some(),
        version,
        detail,
    })
}
