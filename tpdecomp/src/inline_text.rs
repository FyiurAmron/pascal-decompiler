//! `inline` statements for a compiler without `asm` blocks.
//!
//! For such a profile `assembler_items` writes every instruction as `db`
//! with its original bytes and the mnemonic in a comment. The passes over
//! the finished body see ordinary `asm` blocks, which become `inline` here.
//!
//! The bytes are fixed. A jump out of a block or a far call is right only
//! while the code around it keeps its size and its segment; `inline` cannot
//! relocate the segment word of a call.

/// Rewrite each `asm` block of a source as `inline`. A Pascal label inside
/// a block splits it, and a local label is no longer needed.
pub fn inline_assembly(source: &str) -> String {
    let mut lines = Vec::new();
    let mut block: Option<(String, Vec<(String, String)>)> = None;
    for line in source.split('\n') {
        let text = line.trim();
        let Some((indent, bytes)) = &mut block else {
            if text == "asm" {
                block = Some((line[..line.len() - line.trim_start().len()].to_owned(), Vec::new()));
            } else {
                lines.push(line.to_owned());
            }
            continue;
        };
        if let Some(data) = text.strip_prefix("db ") {
            let (data, note) = data.split_once('{').map_or((data, ""), |(data, note)| (data, note.trim_end_matches('}').trim()));
            bytes.push((data.split(',').map(|byte| byte_text(byte.trim())).collect::<Vec<_>>().join("/"), note.to_owned()));
        } else if text.starts_with('{') {
            // A note cannot precede the bytes it describes inside `inline`.
            flush(&mut lines, indent, bytes);
            lines.push(line.to_owned());
        } else if text.starts_with("end;") {
            flush(&mut lines, indent, bytes);
            block = None;
        } else if text.ends_with(':') {
            if !text.starts_with('@') {
                flush(&mut lines, indent, bytes);
                lines.push(format!("{indent}{text}"));
            }
        } else {
            // Not expressible as bytes; TPC reports the line.
            flush(&mut lines, indent, bytes);
            lines.push(format!("{indent}asm {text} end;"));
        }
    }
    // Without {$N+} there are no other floating-point types than Real.
    lines.join("\n").replace(": Double;", ": array[0..7] of Byte;").replace(": Extended;", ": array[0..9] of Byte;")
}

/// `$EB` from `$EB` or `0EBh`.
fn byte_text(byte: &str) -> String {
    match byte.strip_suffix('h') {
        Some(hex) => format!("${:0>2}", hex.trim_start_matches('0')),
        None if byte.starts_with('$') => byte.to_owned(),
        None => byte.parse::<u8>().map_or_else(|_| byte.to_owned(), |value| format!("${value:02X}")),
    }
}

fn flush(lines: &mut Vec<String>, indent: &str, bytes: &mut Vec<(String, String)>) {
    let Some(last) = bytes.len().checked_sub(1) else { return };
    lines.push(format!("{indent}inline("));
    for (index, (data, note)) in bytes.drain(..).enumerate() {
        let separator = if index == last { "" } else { "/" };
        let note = if note.is_empty() { String::new() } else { format!(" {{ {note} }}") };
        lines.push(format!("{indent}  {data}{separator}{note}"));
    }
    lines.push(format!("{indent});"));
}

#[cfg(all(test, not(feature = "python")))]
mod tests {
    use super::*;

    #[test]
    fn blocks_become_inline_and_keep_pascal_labels() {
        let source = "begin\n  G := 1;\n  asm\n    db $3C, $31 { cmp al, 31h }\n    db 0EBh, 2\n    @L0005:\n    L0006:\n    db $90\n  end;\nend.\n";
        assert_eq!(inline_assembly(source), "begin\n  G := 1;\n  inline(\n    $3C/$31/ { cmp al, 31h }\n    $EB/$02\n  );\n  \
            L0006:\n  inline(\n    $90\n  );\nend.\n");
        assert_eq!(crate::reindent::code_ratio(&inline_assembly(source)).0, 4);
        let plain = "begin\n  asm_count := 1;\nend.\n";
        assert_eq!(inline_assembly(plain), plain);
    }
}
