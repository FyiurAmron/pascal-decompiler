//! Wrap the long lines of finished Pascal sources.
//!
//! TPC ignores line breaks between tokens, so any break there keeps the code.

use crate::source_types::LINE_CAP;

const CONTROL: [&str; 3] = ["then", "do", "else"];

/// A space outside strings and comments, with the brackets open around it.
struct Gap {
    at: usize,
    depth: i64,
    index: i64,
}

/// What a scan of one line finds. None if a comment or a string stays open.
struct Scan {
    gaps: Vec<Gap>,
    depth: i64,
    comment: bool,
}

fn scan(line: &str) -> Option<Scan> {
    let bytes = line.as_bytes();
    let mut found = Scan { gaps: Vec::new(), depth: 0, comment: false };
    let mut index = 0;
    let mut at = line.len() - line.trim_start().len();
    while at < bytes.len() {
        let close: &[u8] = match bytes[at] {
            b'\'' => b"'",
            b'{' => b"}",
            b'(' if bytes.get(at + 1) == Some(&b'*') => b"*)",
            other => {
                index += i64::from(other == b'[') - i64::from(other == b']');
                match other {
                    b'(' | b'[' => found.depth += 1,
                    b')' | b']' => found.depth -= 1,
                    b' ' => found.gaps.push(Gap { at, depth: found.depth, index }),
                    _ => {}
                }
                at += 1;
                continue;
            }
        };
        let open = if close.len() == 2 { 2 } else { 1 };
        // A compiler directive belongs to the code.
        found.comment |= close != b"'" && bytes.get(at + open) != Some(&b'$');
        at += open + bytes[at + open..].windows(close.len()).position(|window| window == close)? + close.len();
    }
    Some(found)
}

fn last_word(text: &str) -> &str {
    let start = text.rfind(|letter: char| !letter.is_ascii_alphanumeric() && letter != '_').map_or(0, |at| at + 1);
    &text[start..]
}

/// Whether an expression or a list goes on behind `text`.
fn open_end(text: &str) -> bool {
    !text.ends_with(';') && cost(text).is_some()
}

/// How badly a break behind `text` separates what belongs together. None if
/// nothing goes on there.
fn cost(text: &str) -> Option<i64> {
    Some(match text.as_bytes().last()? {
        b',' | b';' => 0,
        b'=' if text.ends_with(":=") => 10,
        b'+' | b'-' => 8,
        b'=' | b'<' | b'>' | b'*' | b'/' => 60,
        _ => match last_word(text) {
            "and" | "or" | "xor" => 0,
            "div" | "mod" | "in" => 60,
            _ => return None,
        },
    })
}

/// Split one line at `width` columns. A line that offers no break stays long.
fn split(line: &str, width: usize, step: usize, out: &mut Vec<String>) {
    let indent = line.len() - line.trim_start().len();
    let gaps = scan(line).map_or_else(Vec::new, |found| found.gaps);
    if line.len() <= width || gaps.is_empty() {
        out.push(line.to_owned());
        return;
    }
    let rest = |at: usize, step: usize| format!("{}{}", " ".repeat(indent + step), line[at..].trim_start());
    // The statement of a branch or a loop goes on a line of its own.
    let branch = gaps.iter().find(|gap| {
        let next = &line[gap.at + 1..];
        gap.depth == 0 && CONTROL.contains(&last_word(&line[..gap.at]))
            && !next.starts_with("begin") && !next.starts_with(['{', '('])
    }).filter(|gap| gap.at <= width);
    if let Some(gap) = branch {
        out.push(line[..gap.at].to_owned());
        split(&rest(gap.at, 2), width, 4, out);
        return;
    }
    // Prefer few open brackets and weak operators, then a full line.
    let best = gaps.iter().filter(|gap| {
        // The comment of a declaration stays beside it.
        gap.at > indent + step && gap.at <= width && !line[gap.at + 1..].starts_with('{')
    }).filter_map(|gap| {
        let cost = cost(&line[..gap.at])? + gap.depth * 24 + gap.index * 60 + (width - gap.at) as i64;
        Some((cost, gap))
    }).min_by_key(|&(cost, _)| cost);
    let Some((_, gap)) = best else {
        out.push(line.to_owned());
        return;
    };
    out.push(line[..gap.at].to_owned());
    // Later lines of the statement keep the indent of the second one.
    split(&rest(gap.at, step), width, 0, out);
}

/// Wrap the lines beyond `width` columns. Assembly and comments stay.
pub(crate) fn wrap(source: &str, width: usize) -> String {
    let lines: Vec<&str> = source.split('\n').collect();
    let mut out: Vec<String> = Vec::with_capacity(lines.len());
    let (mut index, mut assembly, mut comment) = (0, false, false);
    while index < lines.len() {
        let line = lines[index];
        let text = line.trim();
        let kept = if assembly {
            assembly = text != "end;";
            true
        } else if comment {
            comment = !text.contains('}');
            true
        } else {
            assembly = text == "asm";
            assembly || text.starts_with("asm ")
        };
        let found = if kept { None } else { scan(line) };
        let Some(found) = found else {
            comment |= !kept && line.rfind('{').is_some_and(|open| !line[open..].contains('}'));
            out.push(line.to_owned());
            index += 1;
            continue;
        };
        // Join a statement that is wrapped already.
        let mut depth = found.depth;
        // The rows of an initialized table keep their layout.
        let mut plain = !found.comment && !(text.contains(": ") && text.contains(" = ("));
        let mut end = index + 1;
        while plain && (depth > 0 || open_end(lines[end - 1])) {
            let Some(next) = lines.get(end).and_then(|next| scan(next)) else {
                plain = false;
                break;
            };
            depth += next.depth;
            plain = !next.comment;
            end += 1;
        }
        if !plain || depth != 0 { end = index + 1 }
        let group = &lines[index..end];
        index = end;
        let mut whole = group[0].to_owned();
        for line in &group[1..] {
            if !whole.ends_with(['(', '[']) { whole.push(' ') }
            whole.push_str(line.trim_start());
        }
        let header = ["procedure ", "function ", "constructor ", "destructor "].iter().any(|word| text.starts_with(word));
        let mut wrapped = Vec::new();
        split(&whole, width, if header { 2 } else { 4 }, &mut wrapped);
        if wrapped.iter().all(|line| line.len() <= LINE_CAP) {
            out.extend(wrapped);
        } else {
            out.extend(group.iter().map(|&line| line.to_owned()));
        }
    }
    out.join("\n")
}

#[cfg(test)]
mod tests {
    use super::wrap;

    fn check(source: &str, expected: &str) {
        assert_eq!(wrap(source, 40), expected);
        assert_eq!(wrap(expected, 40), expected);
    }

    #[test]
    fn breaks_follow_operators_and_commas() {
        check("  G0050 := G0052 + G0054 * (G0056 + G0058) + G005A;",
            "  G0050 := G0052 +\n      G0054 * (G0056 + G0058) + G005A;");
        check("  WriteLn('one, two and three', G0052, G0054, G0056, G0058, G005A);",
            "  WriteLn('one, two and three', G0052,\n      G0054, G0056, G0058, G005A);");
        check("  G0050[G0052 + 1] := G0054 * G0056 * G0058;",
            "  G0050[G0052 + 1] :=\n      G0054 * G0056 * G0058;");
        check("procedure P0000(A0: Integer; A1: string; var A2: Word);",
            "procedure P0000(A0: Integer; A1: string;\n  var A2: Word);");
    }

    #[test]
    fn a_long_branch_moves_its_statement() {
        check("  if G0050 = 0 then WriteLn('one', G0052, G0054);",
            "  if G0050 = 0 then\n    WriteLn('one', G0052, G0054);");
        check("  if (G0050 = 0) and (G0052 = 0) and (G0054 = 0) then begin",
            "  if (G0050 = 0) and (G0052 = 0) and\n      (G0054 = 0) then begin");
    }

    #[test]
    fn a_wrapped_statement_is_wrapped_again_as_a_whole() {
        check("  WriteLn('one', G0052, G0054, G0056, G0058,\n    G005A);",
            "  WriteLn('one', G0052, G0054, G0056,\n      G0058, G005A);");
        check("  G0050 := G0052 +\n  G0054;", "  G0050 := G0052 + G0054;");
    }

    #[test]
    fn strings_comments_and_assembly_stay_whole() {
        for kept in [
            "  WriteLn('a string, and more of it, that is too long');",
            "  { a comment, and more of it, that is too long }",
            "  { a comment, and more of it, that is too long,\n    and goes on, and on, and on, and on, and on }",
            "  asm\n    db 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13\n  end;",
            "  C0050: array[0..3] of Byte = (1, 2,\n    3, 4);",
            "  G0050: Word; { ds:0050h, and more of it, too long }",
        ] {
            assert_eq!(wrap(kept, 40), kept);
        }
    }
}
