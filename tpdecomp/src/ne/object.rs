//! OMF code slices for BPC /CP. A far pointer needs one FIXUPP entry:
//! separate offset and selector fixups produce different NE records.
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Copy)]
pub(super) enum Kind {
    Pointer,
    Selector,
    Offset,
}

pub(super) enum Target {
    /// The start of this object's CODE contribution.
    Code,
    /// A zero-length DATA contribution. Use for automatic data selectors.
    Data,
    /// Pascal procedure, variable, typed constant or imported declaration.
    External(String),
}

pub(super) struct Fixup {
    /// First byte of the field in the supplied slice.
    pub at: usize,
    pub kind: Kind,
    pub target: Target,
    /// Displacement from the symbol, including for code selectors. BPC
    /// carries this word into the NE selector record's target offset.
    pub addend: u16,
}

fn record(out: &mut Vec<u8>, kind: u8, payload: &[u8]) {
    let start = out.len();
    out.push(kind);
    out.extend_from_slice(&((payload.len() + 1) as u16).to_le_bytes());
    out.extend_from_slice(payload);
    let checksum = out[start..].iter().fold(0u8, |sum, &b| sum.wrapping_sub(b));
    out.push(checksum);
}

fn symbol(name: &str) -> Result<String, String> {
    if name.len() > 63
        || !name.as_bytes().first().is_some_and(|b| b.is_ascii_alphabetic() || *b == b'_')
        || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return Err(format!("invalid BPC object symbol: {name}"));
    }
    Ok(name.to_ascii_uppercase())
}

/// Public offsets and fixup sites are relative to `code`. Keep fixups in
/// NE table order: BPC emits one record per pointer or selector, even for
/// repeated targets. Order within one LEDATA record need not be ascending.
pub(super) fn code_object(
    code: &[u8],
    publics: &[(String, usize)],
    fixups: &[Fixup],
) -> Result<Vec<u8>, String> {
    let size = u16::try_from(code.len()).map_err(|_| "oversized BPC code object")?;
    if size == 0 || publics.is_empty() {
        return Err("BPC object needs code and a public symbol".into());
    }
    let mut out = Vec::new();
    record(&mut out, 0x80, b"\x02::");
    record(&mut out, 0x96, b"\0\x04CODE\x04DATA\0");
    let [lo, hi] = size.to_le_bytes();
    record(&mut out, 0x98, &[0x48, lo, hi, 2, 1, 1]);
    if fixups.iter().any(|f| matches!(f.target, Target::Data)) {
        record(&mut out, 0x98, &[0x48, 0, 0, 3, 1, 1]);
    }
    let mut defined = BTreeSet::new();
    for (name, at) in publics {
        let name = symbol(name)?;
        if *at >= code.len() || !defined.insert(name.clone()) {
            return Err(format!("invalid BPC public: {name}"));
        }
        let mut entry = vec![0, 1, name.len() as u8];
        entry.extend_from_slice(name.as_bytes());
        entry.extend_from_slice(&(*at as u16).to_le_bytes());
        entry.push(0);
        record(&mut out, 0x90, &entry);
    }

    let mut data = code.to_vec();
    let mut fields = vec![0; code.len()];
    let mut externals = BTreeMap::new();
    let mut entries = Vec::new();
    for fix in fixups {
        let (loc, width) = match fix.kind {
            Kind::Pointer => (0xcc, 4),
            Kind::Selector => (0xc8, 2),
            Kind::Offset => (0xc4, 2),
        };
        let at = fix.at;
        if at > code.len() || at + width > code.len() || fields[at..at + width].iter().any(|&v| v != 0) {
            return Err(format!("invalid BPC fixup at {at:#x}"));
        }
        fields[at..at + width].fill(at + 1);
        data[at..at + width].fill(0);
        data[at..at + 2].copy_from_slice(&fix.addend.to_le_bytes());
        let target = match &fix.target {
            Target::Code => vec![0x54, 1],
            Target::Data => vec![0x54, 2],
            Target::External(name) => {
                let name = symbol(name)?;
                if defined.contains(&name) {
                    return Err(format!("BPC external repeats public: {name}"));
                }
                let next = externals.len() + 1;
                let index = *externals.entry(name.clone()).or_insert_with(|| {
                    let mut entry = vec![name.len() as u8];
                    entry.extend_from_slice(name.as_bytes());
                    entry.push(0);
                    record(&mut out, 0x8c, &entry);
                    next
                });
                match index {
                    1..=127 => vec![0x56, index as u8],
                    128..=32767 => vec![0x56, 0x80 | (index >> 8) as u8, index as u8],
                    _ => return Err("too many BPC externals".into()),
                }
            }
        };
        entries.push((at, loc, target));
    }

    // At most 192 two-byte fields and five bytes per FIXUPP subrecord.
    // Keep both records below 1 KiB and never split a relocated field.
    let mut start = 0;
    let mut entries = entries.into_iter().peekable();
    while start < data.len() {
        let mut end = (start + 384).min(data.len());
        if end < data.len() && fields[end] != 0 {
            end = fields[end] - 1;
        }
        let mut chunk = vec![1];
        chunk.extend_from_slice(&(start as u16).to_le_bytes());
        chunk.extend_from_slice(&data[start..end]);
        record(&mut out, 0xa0, &chunk);
        let mut fixes = Vec::new();
        while let Some((at, loc, target)) = entries.next_if(|e| e.0 < end) {
            let pos = at.checked_sub(start).ok_or("BPC fixup order crosses LEDATA records")?;
            fixes.extend_from_slice(&[loc | (pos >> 8) as u8, pos as u8]);
            fixes.extend_from_slice(&target);
        }
        if !fixes.is_empty() {
            record(&mut out, 0x9c, &fixes);
        }
        start = end;
    }
    record(&mut out, 0x8a, &[0]);
    Ok(out)
}
