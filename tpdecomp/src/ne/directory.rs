//! Flat NASM source for the Borland NE tables preceding the segments.
use std::fmt::Write;

fn word(b: &[u8], at: usize) -> usize {
    u16::from_le_bytes([b[at], b[at + 1]]) as usize
}

fn bytes(out: &mut String, data: &[u8]) {
    if !data.is_empty() && data.iter().all(|&b| b == 0) {
        writeln!(out, "    times {} db 0", data.len()).unwrap();
        return;
    }
    for row in data.chunks(16) {
        out.push_str("    db ");
        for (i, b) in row.iter().enumerate() {
            if i != 0 {
                out.push_str(", ");
            }
            write!(out, "0x{b:02x}").unwrap();
        }
        out.push('\n');
    }
}

fn name(out: &mut String, table: &mut &[u8]) -> Result<(), String> {
    let (&len, rest) = table.split_first().ok_or("missing NE name")?;
    let (text, rest) = rest.split_at_checked(len as usize).ok_or("short NE name")?;
    *table = rest;
    if !text.is_empty() && text.iter().all(|b| b.is_ascii_alphanumeric() || b" ._+-:/".contains(b)) {
        writeln!(out, "    db {len}, '{}'", std::str::from_utf8(text).unwrap()).unwrap();
    } else {
        writeln!(out, "    db {len}").unwrap();
        bytes(out, text);
    }
    Ok(())
}

fn names(out: &mut String, mut table: &[u8]) -> Result<(), String> {
    while let Some(&len) = table.first() {
        name(out, &mut table)?;
        if len == 0 {
            bytes(out, table);
            break;
        }
        let (ordinal, rest) = table.split_at_checked(2).ok_or("short NE name ordinal")?;
        writeln!(out, "    dw {} ; ordinal", word(ordinal, 0)).unwrap();
        table = rest;
    }
    Ok(())
}

fn entries(out: &mut String, mut table: &[u8]) -> Result<(), String> {
    while let Some(&count) = table.first() {
        if count == 0 {
            out.push_str("    db 0 ; end of bundles\n");
            bytes(out, &table[1..]);
            break;
        }
        let &seg = table.get(1).ok_or("short NE entry bundle")?;
        writeln!(out, "    db {count}, {seg} ; count, segment").unwrap();
        table = &table[2..];
        if seg == 0 {
            continue; // Unused ordinals.
        }
        let width = if seg == 255 { 6 } else { 3 };
        let (bundle, rest) = table.split_at_checked(width * count as usize).ok_or("short NE entries")?;
        for record in bundle.chunks_exact(width) {
            writeln!(out, "    db 0x{:02x} ; flags", record[0]).unwrap();
            if seg == 255 {
                writeln!(out, "    dw 0x{:04x} ; movable entry thunk", word(record, 1)).unwrap();
                writeln!(out, "    db {} ; segment", record[3]).unwrap();
            }
            writeln!(out, "    dw 0x{:04x} ; offset", word(record, width - 2)).unwrap();
        }
        table = rest;
    }
    Ok(())
}

pub(super) fn header(raw: &[u8], image: &super::Image) -> Result<(String, usize), String> {
    let h = super::image::header(raw).filter(|h| h.len() >= 64).ok_or("missing NE header")?;
    let base = raw.len() - h.len();
    let directory = word(h, 34);
    let resources = word(h, 36);
    let resident = word(h, 38);
    let modules = word(h, 40);
    let imports = word(h, 42);
    let entry = word(h, 4);
    let entry_end = entry + word(h, 6);
    let nonresident = u32::from_le_bytes(h[44..48].try_into().unwrap()) as usize;
    let description = nonresident.checked_sub(base).ok_or("invalid NE nonresident offset")?;
    let end = description.checked_add(word(h, 32)).ok_or("NE name table overflow")?;
    let directory_end = directory + 8 * image.segments.len();
    let module_end = modules + 2 * word(h, 30);
    if ![64, directory, directory_end, resources, resident, modules, module_end,
        imports, entry, entry_end, description, end, h.len()].is_sorted() {
        return Err("overlapping or truncated NE tables".into());
    }

    let mut out = format!(
        "    db 'NE', {}, {} ; linker version
    dw Entries-NEHeader, EntriesEnd-Entries
    dd 0x{:08x} ; checksum
    dw 0x{:04x}, {} ; flags, automatic data segment
    dw {}, {} ; heap, stack sizes
    dw 0x{:04x}, {} ; IP, CS
    dw 0x{:04x}, {} ; SP, SS
",
        h[2], h[3], u32::from_le_bytes(h[8..12].try_into().unwrap()),
        word(h, 12), image.ds, word(h, 16), word(h, 18), image.ip, image.cs,
        word(h, 24), word(h, 26)
    );
    out.push_str("    dw (DirectoryEnd-Directory)/8, (ModulesEnd-Modules)/2
    dw NonresidentEnd-Nonresident
    dw Directory-NEHeader, Resources-NEHeader
    dw Resident-NEHeader, Modules-NEHeader, Imports-NEHeader
    dd Nonresident-$$
");
    let shift = word(h, 50);
    writeln!(out, "    dw {}, {shift}, {} ; movable entries, sector shift, resources", word(h, 48), word(h, 52)).unwrap();
    writeln!(out, "    db {}, 0x{:02x} ; target OS, flags", h[54], h[55]).unwrap();
    writeln!(out, "    dw {}, {}, {}, 0x{:04x} ; thunks, segment refs, swap, version",
        word(h, 56), word(h, 58), word(h, 60), word(h, 62)).unwrap();
    bytes(&mut out, &h[64..directory]);

    out.push_str("Directory:\n    ; sector, file size, flags, allocation\n");
    for (&id, row) in image.segments.keys().zip(h[directory..directory_end].chunks_exact(8)) {
        if word(row, 0) == 0 {
            write!(out, "    dw 0, {}", word(row, 2)).unwrap();
        } else {
            write!(out, "    dw (S{id}-$$) >> {shift}, (End{id}-S{id}) & 0xffff").unwrap();
        }
        writeln!(out, ", 0x{:04x}, 0x{:04x} ; segment {id}", word(row, 4), word(row, 6)).unwrap();
    }
    out.push_str("DirectoryEnd:\n");
    bytes(&mut out, &h[directory_end..resources]);
    out.push_str("Resources:\n");
    match &h[resources..resident] {
        [lo, hi, 0, 0] => writeln!(out, "    dw {}, 0 ; resource shift, end", u16::from_le_bytes([*lo, *hi])).unwrap(),
        data => bytes(&mut out, data),
    }
    out.push_str("Resident:\n");
    names(&mut out, &h[resident..modules])?;
    out.push_str("Modules:\n");
    let mut table = &h[imports..entry];
    let mut labels = std::collections::BTreeSet::new();
    let mut strings = String::new();
    while !table.is_empty() {
        // Distinct offsets can contain identical module names.
        let offset = entry - imports - table.len();
        labels.insert(offset);
        writeln!(strings, "ImportName{offset}:").unwrap();
        name(&mut strings, &mut table)?;
    }
    for row in h[modules..module_end].chunks_exact(2) {
        let offset = word(row, 0);
        if !labels.contains(&offset) {
            return Err("invalid NE module name offset".into());
        }
        writeln!(out, "    dw ImportName{offset}-Imports").unwrap();
    }
    out.push_str("ModulesEnd:\n");
    bytes(&mut out, &h[module_end..imports]);
    out.push_str("Imports:\n");
    out.push_str(&strings);
    out.push_str("Entries:\n");
    entries(&mut out, &h[entry..entry_end])?;
    out.push_str("EntriesEnd:\n");
    bytes(&mut out, &h[entry_end..description]);
    out.push_str("Nonresident:\n");
    names(&mut out, &h[description..end])?;
    out.push_str("NonresidentEnd:\n");
    Ok((out, base + end))
}
