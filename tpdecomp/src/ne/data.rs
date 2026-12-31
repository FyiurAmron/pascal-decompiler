//! Automatic data shared by BPC /CP modules. The program can own the
//! application sections when all other modules address them by DS offset.
use super::Image;
use std::collections::BTreeSet;
use std::fmt::Write;

pub(super) struct Data {
    pub declarations: String,
    /// Reference each section once in live code or the smart linker drops
    /// it. Each pair is a BASM symbol and its expected offset in DS.
    pub anchors: Vec<(String, u16)>,
}

fn word(bytes: &[u8]) -> usize {
    u16::from_le_bytes([bytes[0], bytes[1]]) as usize
}

pub(super) fn recover(image: &Image, system: i64) -> Option<Data> {
    let ds = image.segments.get(&image.ds).filter(|s| s.data)?;
    let code = &image.segments.get(&system)?.code;
    // System initializes Input and Output by passing each Text twice.
    // Their offsets delimit the application variables even when optional
    // heap and floating point support change the size of System's BSS.
    let file = |s: &[u8]| matches!(s, [0xb8, _, _, 0x1e, 0x50, 0x1e, 0x50]);
    let init = code.windows(27).find(|s| file(&s[..7]) && file(&s[20..])
        && word(&s[21..]) == word(&s[1..]) + 256)?;
    let input = word(&init[1..]);
    let bytes = &ds.code;
    // BPC's loader header precedes application typed constants. System's
    // HInstance through FileMode occupy 46 bytes followed by error text.
    const HEADER: [u8; 16] = [0, 0, 0, 0, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    let start = HEADER.len();
    let tail = bytes.strip_suffix(b"\r\n").unwrap_or(bytes)
        .strip_suffix(b"Runtime error 000 at 0000:0000.\r\n$")?;
    let end = tail.len().checked_sub(46)?;
    if !bytes.starts_with(&HEADER) || end < start || end % 2 != 0
        || input < bytes.len() || input + 512 > ds.mem as usize
    {
        return None;
    }

    // A far pointer's selector is the second word in the decoded image.
    // Split at both ends of each reference so @Kxxxx binds to a declared
    // constant. Forward references and overlapping fields need other forms.
    let mut cuts = BTreeSet::from([start, end]);
    for &pos in &ds.relocs {
        let at = usize::try_from(pos).ok()?.checked_sub(2)?;
        let ptr = bytes.get(at..at + 4)?;
        let target = word(ptr);
        if word(&ptr[2..]) != image.ds as usize || at + 4 > end
            || !(start..at).contains(&target) || target % 2 != 0 || at % 2 != 0
        {
            return None;
        }
        cuts.extend([target, at, at + 4]);
    }
    let mut declarations = String::new();
    let mut anchors = Vec::new();
    if start < end {
        declarations.push_str("const\n");
        anchors.push((format!("K{start:04X}"), start as u16));
    }
    let mut at = start;
    for next in cuts.into_iter().skip(1) {
        let part = &bytes[at..next];
        if ds.relocs.contains(&(at as i64 + 2)) {
            if part.len() != 4 { return None; }
            writeln!(declarations, "  K{at:04X}: Pointer = @K{:04X};", word(part)).unwrap();
        } else {
            writeln!(declarations, "  K{at:04X}: array[0..{}] of Byte = (", part.len() - 1).unwrap();
            for (i, b) in part.iter().enumerate() {
                if i % 16 == 0 { declarations.push_str("    "); }
                write!(declarations, "${b:02X}").unwrap();
                if i + 1 == part.len() {
                    declarations.push_str(");\n");
                } else if i % 16 == 15 {
                    declarations.push_str(",\n");
                } else {
                    declarations.push_str(", ");
                }
            }
        }
        at = next;
    }
    if input > bytes.len() {
        let base = bytes.len();
        anchors.push((format!("BSS{base:04X}"), base as u16));
        writeln!(declarations, "var\n  BSS{base:04X}: array[0..{}] of Byte;", input - base - 1).unwrap();
    }
    Some(Data { declarations, anchors })
}
