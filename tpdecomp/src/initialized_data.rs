//! Typed constants between the first data word and the constants of System.
//!
//! The source plan starts the variables behind the constants of System
//! alone. When the program or a unit has typed constants of its own, their
//! bytes come first and every variable lies higher. The plan then declares
//! a gap of that size, and a constant that the code names as a variable.

use std::sync::LazyLock;

use indexmap::IndexMap;
use regex::Regex;

use crate::bundle_render::BundleFiles;
use crate::mz::Mz;

static FIELD: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^  ([BFGP])([0-9A-F]{4}): ([^;]+);").unwrap());

/// The value of a typed constant, or None for a type that is not known here.
fn value(kind: &str, bytes: &[u8]) -> Option<String> {
    Some(match (kind, bytes) {
        ("Byte", [byte]) => byte.to_string(),
        ("ShortInt", [byte]) => (*byte as i8).to_string(),
        ("Integer", &[low, high]) => i16::from_le_bytes([low, high]).to_string(),
        ("Word", &[low, high]) => u16::from_le_bytes([low, high]).to_string(),
        ("LongInt", &[a, b, c, d]) => i32::from_le_bytes([a, b, c, d]).to_string(),
        ("string", _) => string(bytes)?,
        _ if kind.starts_with("array[0..") && kind.ends_with("] of Byte") => {
            let rows: Vec<_> = bytes.chunks(16)
                .map(|row| row.iter().map(u8::to_string).collect::<Vec<_>>().join(", ")).collect();
            format!("(\n    {})", rows.join(",\n    "))
        }
        _ => return None,
    })
}

/// The literal of a `string` constant. TPC clears the bytes behind it.
fn string(bytes: &[u8]) -> Option<String> {
    let (&length, rest) = bytes.split_first().filter(|_| bytes.len() == 256)?;
    let (text, unused) = rest.split_at(usize::from(length));
    if unused.iter().any(|&byte| byte != 0) || !text.iter().all(|byte| (0x20..0x7F).contains(byte)) {
        return None;
    }
    let parts: Vec<_> = text.chunks(80).map(|part| {
        format!("'{}'", String::from_utf8_lossy(part).replace('\'', "''"))
    }).collect();
    Some(if parts.is_empty() { "''".into() } else { parts.join(" +\n    ") })
}

/// Declare bytes that no variable names.
fn unnamed(at: usize, bytes: &[u8]) -> Option<String> {
    let name = format!("C{at:04X}");
    let kind = match bytes {
        [_, _] => "Word".to_owned(),
        [length, ..] if *length != 0 && string(bytes).is_some() => "string".to_owned(),
        _ => format!("array[0..{}] of Byte", bytes.len() - 1),
    };
    Some(format!("  {name}: {kind} = {};", value(&kind, bytes)?))
}

/// The size of a variable that starts in the prefix.
fn size(kind: &str) -> Option<usize> {
    crate::source_layout::local_size(kind).or_else(|| (kind == "string").then_some(256))
        .and_then(|size| usize::try_from(size).ok())
}

/// Declare `prefix`, the data below the constants of System, in the source
/// that uses it. The planned variables start at `base`.
pub(crate) fn declare(sources: &mut IndexMap<String, String>, main_file: &str, prefix: &[u8], base: usize) -> Option<()> {
    static OPERAND: LazyLock<Regex> = LazyLock::new(|| Regex::new(
        r"(?m)^ +(?:(?:mov|cmp|add|sub) [^\n\[]*(byte|word) ptr \[(?:([0-9A-F]+)h|([0-9]))\]|mov (?:ax|bx|cx|dx|si|di), (?:([0-9A-F]+)h|([0-9]))$)",
    ).unwrap());
    let first = base + prefix.len() - 2;
    let mut named = IndexMap::new();
    let mut owner = None;
    let mut edits = Vec::new();
    for (file, text) in sources.iter().filter(|(file, _)| file.ends_with(".PAS") && !file.starts_with('_')) {
        let lines: Vec<_> = text.split('\n').collect();
        let Some(head) = lines.iter().position(|line| *line == "var") else { continue };
        let end = head + 1 + lines[head + 1..].iter().position(|line| !line.starts_with(' '))?;
        let mut kept = Vec::new();
        let mut changed = false;
        for line in &lines[head + 1..end] {
            let field = FIELD.captures(line).filter(|_| !line.contains(" absolute "))
                .and_then(|field| Some((field[1].to_owned(), usize::from_str_radix(&field[2], 16).ok()?, field[3].to_owned())));
            let Some((letter, at, kind)) = field.filter(|field| field.1 < first) else {
                kept.push((*line).to_owned());
                continue;
            };
            changed = true;
            let size = size(&kind)?;
            if matches!(letter.as_str(), "F" | "P") {
                // The gap can reach into the variables.
                if at + size > first {
                    kept.push(format!("  F{first:04X}: array[0..{}] of Byte;", at + size - first - 1));
                }
                continue;
            }
            if at < 2 || at + size > prefix.len() || owner.as_ref().is_some_and(|owner| owner != file) {
                return None;
            }
            owner = Some(file.clone());
            named.insert(at, (size, format!("  {letter}{at:04X}: {kind} = {};", value(&kind, &prefix[at..at + size])?)));
        }
        if changed {
            let mut out = lines[..head].iter().map(|line| (*line).to_owned()).collect::<Vec<_>>();
            if kept.iter().any(|line| FIELD.is_match(line)) {
                out.push("var".into());
                out.extend(kept);
            }
            out.extend(lines[end..].iter().map(|line| (*line).to_owned()));
            edits.push((file.clone(), out.join("\n")));
        }
    }
    for (file, text) in edits {
        sources.insert(file, text);
    }
    named.sort_unstable_keys();
    let mut cursor = 2;
    let mut lines = vec!["const".to_owned()];
    for (at, (size, line)) in named {
        if at < cursor {
            return None;
        }
        if at > cursor {
            lines.push(unnamed(cursor, &prefix[cursor..at])?);
        }
        lines.push(line);
        cursor = at + size;
    }
    if cursor < prefix.len() {
        lines.push(unnamed(cursor, &prefix[cursor..])?);
    }
    let owner = match owner {
        Some(owner) => owner,
        // TPC leaves out constants without a symbolic reference.
        None => {
            let (file, range, operand) = sources.iter().filter(|(file, _)| file.ends_with(".PAS") && !file.starts_with('_'))
                .find_map(|(file, text)| OPERAND.captures_iter(text).find_map(|found| {
                    let (digits, radix) = found.get(2).or_else(|| found.get(4)).map(|digits| (digits, 16))
                        .or_else(|| Some((found.get(3).or_else(|| found.get(5))?, 10)))?;
                    let at = usize::from_str_radix(digits.as_str(), radix).ok().filter(|at| (2..prefix.len()).contains(at))?;
                    let suffix = usize::from(radix == 16);
                    let index = if at == 2 { String::new() } else { format!(" + {}", at - 2) };
                    Some(if found.get(1).is_some() {
                        (file.clone(), digits.start() - 1..digits.end() + suffix + 1, format!("C0002{index}"))
                    } else {
                        (file.clone(), digits.start()..digits.end() + suffix, format!("offset C0002{index}"))
                    })
                }))?;
            sources[&file].replace_range(range, &operand);
            file
        }
    };
    let text = sources.get_mut(&owner)?;
    let heading = if owner == main_file { text.find(";\n")? + 2 } else { text.find("\ninterface\n")? + "\ninterface\n".len() };
    let at = if text[heading..].starts_with("uses ") { heading + text[heading..].find(";\n")? + 2 } else { heading };
    text.insert_str(at, &(lines.join("\n") + "\n"));
    Some(())
}

/// The bundle with its own initialized data declared, for each address at
/// which the variables of the plan can start.
pub(crate) fn candidates(image: &Mz, files: &BundleFiles, main_file: &str, library: &[u8]) -> Vec<BundleFiles> {
    let system = crate::exe::decode_main(image).system_segment
        .and_then(|paragraph| crate::system_recovery::recover_system(image, paragraph, library));
    let Some(system) = system.filter(|system| system.data_prefix.len() > 2 && system.data_prefix[..2] == [0, 0]) else {
        return Vec::new();
    };
    [0x52, 0x50].into_iter().filter_map(|base| {
        let mut files = files.clone();
        if system.pointers.is_empty() {
            declare(&mut files.sources, main_file, system.data_prefix, base)?;
        } else {
            crate::system_recovery::restore_pointer_prefix(image, &mut files.sources, main_file, &system, base as i64)?;
        }
        Some(files)
    }).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn named_constants_keep_their_names() {
        let mut prefix = vec![0; 8];
        prefix[2..].copy_from_slice(&[5, 0, 0xFF, 0xFF, 7, 0]);
        let main = "program T;\nuses U;\nvar\n  G0004: Integer; { ds:0004h }\n  F0052: LongInt;\n  \
            F0056: array[0..3] of Byte;\n  G005A: Word;\nbegin\n  G005A := G0004;\nend.\n";
        let mut sources = IndexMap::from([("T.PAS".to_owned(), main.to_owned())]);
        declare(&mut sources, "T.PAS", &prefix, 0x52).unwrap();
        assert_eq!(sources["T.PAS"], "program T;\nuses U;\nconst\n  C0002: Word = 5;\n  G0004: Integer = -1;\n  \
            C0006: Word = 7;\nvar\n  F0058: array[0..1] of Byte;\n  G005A: Word;\nbegin\n  G005A := G0004;\nend.\n");
    }

    #[test]
    fn a_numeric_operand_names_an_unnamed_constant() {
        let unit = "unit U;\ninterface\nvar\n  F0050: Integer;\n  G0052: Integer;\nimplementation\nbegin\n  asm\n    \
            mov ax, word ptr [2]\n  end;\nend.\n";
        let mut sources = IndexMap::from([("T.PAS".to_owned(), "program T;\nuses U;\nbegin\nend.\n".to_owned()), ("U.PAS".to_owned(), unit.to_owned())]);
        declare(&mut sources, "T.PAS", &[0, 0, 5, 0], 0x50).unwrap();
        assert_eq!(sources["U.PAS"], "unit U;\ninterface\nconst\n  C0002: Word = 5;\nvar\n  G0052: Integer;\nimplementation\nbegin\n  asm\n    \
            mov ax, word ptr C0002\n  end;\nend.\n");
    }

    #[test]
    fn string_constants_are_literals() {
        let mut bytes = vec![0; 256];
        bytes[..4].copy_from_slice(b"\x03a'b");
        assert_eq!(string(&bytes).unwrap(), "'a''b'");
        bytes[9] = 1;
        assert_eq!(string(&bytes), None);
    }
}
