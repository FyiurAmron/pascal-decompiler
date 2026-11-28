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

/// Classify an input using the bundled Turbo Pascal signatures.
pub fn detect_default(data: &[u8]) -> Option<Artifact> {
    detect(
        data,
        &[(TP70_EXE_SIGNATURE.to_vec(), "7.0".into())],
        b"Runtime error ",
        &[(b'Q', "7.0".into(), true), (b'6', "5.5".into(), true)],
    )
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
