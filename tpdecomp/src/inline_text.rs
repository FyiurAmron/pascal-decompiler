//! `inline` statements for a compiler without `asm` blocks.
//!
//! For such a profile `assembler_items` writes every instruction as `db`
//! with its original bytes and the mnemonic in a comment. The passes over
//! the finished body see ordinary `asm` blocks, which become `inline` here.
//!
//! The bytes are fixed. A jump out of a block is right only while the code
//! around it keeps its size. `inline` cannot relocate a segment word, so NOPs
//! and a comment replace an instruction that has one.

/// The end of the comment for a dropped instruction.
pub const DROPPED: &str = "-- segment reloc, NOT encodable in inline()";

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
            let (items, note) = data_items(data);
            // The note of a longer list goes on its last line.
            let count = items.len().div_ceil(16);
            for (index, items) in items.chunks(16).enumerate() {
                bytes.push((items.join("/"), if index + 1 == count { note.clone() } else { String::new() }));
            }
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

/// Write `far` headers with `{$F+}`; the directive `far` is new in TPC 6.0.
/// The state counts where the header ends.
pub fn far_headers(source: &str) -> String {
    let heading = |line: &str| {
        let line = line.trim_start();
        ["procedure ", "function ", "constructor ", "destructor "].iter().any(|word| line.starts_with(word))
    };
    let mut lines: Vec<String> = Vec::new();
    for line in source.split('\n') {
        let (head, forward) = match line.strip_suffix(" far;") {
            Some(head) => (head, ""),
            None => match line.strip_suffix(" far; forward;") {
                Some(head) => (head, " forward;"),
                None => {
                    lines.push(line.to_owned());
                    continue;
                }
            },
        };
        lines.push(format!("{head}{forward}"));
        // A long header has several lines.
        if let Some(first) = lines.iter().rposition(|line| heading(line)) {
            lines.insert(first, "{$F+}".into());
            lines.push("{$F-}".into());
        }
    }
    lines.join("\n")
}

/// Split the operands of `db` into bytes and take the note behind them.
fn data_items(data: &str) -> (Vec<String>, String) {
    let mut items = Vec::new();
    let mut rest = data.trim_start();
    loop {
        if let Some(mut text) = rest.strip_prefix('\'') {
            // A doubled quote stands for one. The source is Latin-1.
            while let Some(char) = text.chars().next() {
                text = &text[char.len_utf8()..];
                if char == '\'' {
                    let Some(quoted) = text.strip_prefix('\'') else { break };
                    text = quoted;
                }
                items.push(format!("${:02X}", char as u32));
            }
            rest = text.trim_start();
        } else {
            let end = rest.find([',', '{']).unwrap_or(rest.len());
            items.push(byte_text(rest[..end].trim()));
            rest = &rest[end..];
        }
        match rest.strip_prefix(',') {
            Some(next) => rest = next.trim_start(),
            None => break,
        }
    }
    (items, rest.trim_start_matches('{').trim_end_matches('}').trim().to_owned())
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
    fn far_headers_use_the_directive() {
        let source = "procedure A; far;\nbegin\nend;\nfunction B(X: Integer;\n  Y: Word): Word; far; forward;\n";
        assert_eq!(far_headers(source), "{$F+}\nprocedure A;\n{$F-}\nbegin\nend;\n{$F+}\nfunction B(X: Integer;\n  \
            Y: Word): Word; forward;\n{$F-}\n");
        assert_eq!(far_headers("procedure A;\n"), "procedure A;\n");
    }

    #[test]
    fn blocks_become_inline_and_keep_pascal_labels() {
        let source = "begin\n  G := 1;\n  asm\n    db $3C, $31 { cmp al, 31h }\n    db 0EBh, 2\n    @L0005:\n    L0006:\n    db $90\n  end;\nend.\n";
        assert_eq!(inline_assembly(source), "begin\n  G := 1;\n  inline(\n    $3C/$31/ { cmp al, 31h }\n    $EB/$02\n  );\n  \
            L0006:\n  inline(\n    $90\n  );\nend.\n");
        assert_eq!(crate::reindent::code_ratio(&inline_assembly(source)).0, 4);
        let text = "  asm\n    db 2, 'I''m, {x', 0 { pool }\n  end;";
        assert_eq!(inline_assembly(text), "  inline(\n    $02/$49/$27/$6D/$2C/$20/$7B/$78/$00 { pool }\n  );");
        let plain = "begin\n  asm_count := 1;\nend.\n";
        assert_eq!(inline_assembly(plain), plain);
    }
}
