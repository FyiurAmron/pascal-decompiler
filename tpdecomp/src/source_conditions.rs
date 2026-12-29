//! Join an `if` that contains only another `if`.
//!
//! TPC 5.5 and 7.01 emit the same code for `if A then begin if B then S end`
//! and for `if A and B then S`, except where the inner one has an `else`.
//! A `begin` and `end` around a single statement have no code either.

use indexmap::IndexMap;

use crate::config::Elide;
use crate::ledger::tpu_symbols_source;
use crate::source_types::blank;

/// The condition as an operand of `and`, or None if it is not simple text.
pub(crate) fn operand(condition: &str) -> Option<String> {
    let code = blank(condition);
    if code.contains(['{', ';']) { return None }
    let mut depth = 0;
    let mut wrap = false;
    let mut word = String::new();
    for letter in code.chars().chain([' ']) {
        if letter.is_ascii_alphanumeric() || letter == '_' {
            word.push(letter.to_ascii_lowercase());
            continue;
        }
        wrap |= depth == 0 && matches!(word.as_str(), "or" | "xor" | "in");
        word.clear();
        match letter {
            '(' | '[' => depth += 1,
            ')' | ']' => depth -= 1,
            '=' | '<' | '>' => wrap |= depth == 0,
            _ => {}
        }
        if depth < 0 { return None }
    }
    (depth == 0).then(|| if wrap { format!("({condition})") } else { condition.to_owned() })
}

/// The indentation, the condition and what follows `then` in a line.
fn guard(line: &str) -> Option<(usize, &str, &str)> {
    let text = line.trim_start();
    let condition = text.strip_prefix("if ")?;
    let code = blank(condition);
    let at = code.find(" then ")?;
    Some((line.len() - text.len(), &condition[..at], &condition[at + 6..]))
}

/// The line and the number of lines that the `if` at `at` joins into.
fn joined(lines: &[String], at: usize, width: usize) -> Option<(String, usize)> {
    let (indent, outer, "begin") = guard(&lines[at])? else { return None };
    let (inner_indent, inner, rest) = guard(lines.get(at + 1)?)?;
    if inner_indent != indent + 2 { return None }
    let closes = |line: Option<&String>, indent: usize| {
        line.is_some_and(|line| line.trim_start() == "end;" && line.len() == indent + 4)
    };
    let last = if rest == "begin" {
        let end = (at + 2..lines.len()).find(|&line| {
            let text = lines[line].trim_start();
            !text.is_empty() && lines[line].len() - text.len() <= inner_indent
        })?;
        if !closes(lines.get(end), inner_indent) { return None }
        end
    } else {
        let code = blank(rest);
        if !code.ends_with(';') || code.contains('{') || code.split(|c: char| !c.is_ascii_alphanumeric()).any(|word| word == "else") {
            return None;
        }
        at + 1
    };
    if !closes(lines.get(last + 1), indent) { return None }
    let text = format!("{:indent$}if {} and {} then {rest}", "", operand(outer)?, operand(inner)?);
    (text.len() <= width).then_some((text, last))
}

/// Join the conditions of all sources that do not follow the line table of a TPU.
pub(crate) fn join(sources: &mut IndexMap<String, String>, width: usize) {
    // Complete evaluation computes both conditions of an `and`.
    if sources.values().any(|source| source.contains("$B+") || source.contains(",B+")) { return }
    for source in sources.values_mut().filter(|source| tpu_symbols_source(source).is_none()) {
        let mut lines: Vec<String> = source.split('\n').map(str::to_owned).collect();
        let mut changed = false;
        // From the end, so that inner pairs are joined first.
        for at in (0..lines.len()).rev() {
            let Some((text, last)) = joined(&lines, at, width) else { continue };
            for line in &mut lines[at + 2..=last.max(at + 1)] {
                if line.starts_with("  ") { line.drain(..2); }
            }
            lines.remove(last + 1);
            lines[at] = text;
            lines.remove(at + 1);
            changed = true;
        }
        if changed { *source = lines.join("\n") }
    }
}

/// Whether the line holds one whole statement that no `else` can bind to.
fn simple(line: &str) -> bool {
    let text = blank(line.trim_start());
    let word = text.split(|c: char| !c.is_ascii_alphanumeric() && c != '_').next().unwrap_or_default();
    let Some(body) = text.strip_suffix(';') else { return false };
    !word.is_empty() && !body.contains([';', '{']) && !body.replace(":=", "").contains(':')
        && !["asm", "begin", "case", "end", "else", "for", "if", "inline", "repeat", "until", "while", "with"]
            .contains(&word.to_ascii_lowercase().as_str())
}

/// The lines that replace the block of one statement at `at`.
fn bare(lines: &[String], at: usize, width: usize, same_line: bool) -> Option<Vec<String>> {
    let [head, body, close] = lines.get(at..at + 3)? else { return None };
    let indent = head.len() - head.trim_start().len();
    let tail = close.get(indent..).filter(|_| close[..indent].trim().is_empty())?.strip_prefix("end")?;
    let head = head.strip_suffix(" begin")?;
    let code = blank(head);
    if code.contains('{') || !simple(body) { return None }
    let word = code.rsplit(|c: char| !c.is_ascii_alphanumeric()).next()?;
    let mut body = body.trim_start();
    let mut rest = None;
    match tail {
        ";" if matches!(word, "then" | "else" | "do") => {}
        _ if word == "then" => {
            rest = Some(tail.strip_prefix(' ').filter(|tail| tail.starts_with("else"))?);
            body = body.strip_suffix(';')?;
        }
        _ => return None,
    }
    let whole = format!("{head} {body}");
    let mut out = if same_line && whole.len() <= width {
        vec![whole]
    } else {
        vec![head.to_owned(), format!("{:1$}{body}", "", indent + 2)]
    };
    if let Some(rest) = rest {
        // A chain of tests reads best with one on each line.
        if out.len() == 1 && out[0].len() + rest.len() < width && !rest.starts_with("else if ")
            && !head.trim_start().starts_with("else ") {
            out[0] = format!("{} {rest}", out[0]);
        } else {
            out.push(format!("{:indent$}{rest}", ""));
        }
    }
    Some(out)
}

/// The line that closes the block of an `else` at `at` with only an `if` in it.
fn else_if(lines: &[String], at: usize) -> Option<usize> {
    let indent_of = |line: &str| line.len() - line.trim_start().len();
    let head = &lines[at];
    if !head.ends_with("else begin") || blank(head).contains('{') { return None }
    let indent = indent_of(head);
    let inner = lines.get(at + 1)?;
    if indent_of(inner) != indent + 2 || !inner.trim_start().starts_with("if ") { return None }
    for (line, text) in lines.iter().enumerate().skip(at + 2) {
        let depth = indent_of(text);
        if text.is_empty() || depth > indent + 2 { continue }
        if depth == indent { return (text.trim_start() == "end;").then_some(line) }
        let part = text.trim_start();
        if depth < indent || part != "end;" && !part.starts_with("end else ") && !part.starts_with("else ") { return None }
    }
    None
}

/// Drop the blocks around single statements, except in sources with a line table.
pub(crate) fn drop_blocks(sources: &mut IndexMap<String, String>, width: usize, style: Elide) {
    let same_line = match style {
        Elide::None => return,
        Elide::NextLine => false,
        Elide::SameLine => true,
    };
    for source in sources.values_mut().filter(|source| tpu_symbols_source(source).is_none()) {
        let mut lines: Vec<String> = source.split('\n').map(str::to_owned).collect();
        // From the end, so that a chain of tests closes from the inside.
        for at in (0..lines.len()).rev() {
            let Some(end) = else_if(&lines, at) else { continue };
            for line in &mut lines[at + 2..end] {
                if line.starts_with("  ") { line.drain(..2); }
            }
            lines.remove(end);
            let test = lines.remove(at + 1);
            let kept = lines[at].len() - "begin".len();
            lines[at].replace_range(kept.., test.trim_start());
        }
        let mut at = 0;
        while at < lines.len() {
            if let Some(new) = bare(&lines, at, width, same_line) {
                at += new.len() - 1;
                let from = at + 1 - new.len();
                lines.splice(from..from + 3, new);
                // The last line may open the next block.
                if lines[at].ends_with(" begin") { continue }
            }
            at += 1;
        }
        *source = lines.join("\n");
    }
}

#[cfg(all(test, not(feature = "python")))]
mod tests {
    use super::*;

    fn after(source: &str) -> String {
        let mut sources = IndexMap::from([("P.PAS".to_owned(), source.to_owned())]);
        join(&mut sources, 100);
        sources.swap_remove("P.PAS").unwrap()
    }

    #[test]
    fn an_if_around_an_if_is_one_condition() {
        for (before, expected) in [
            ("  if A < 5 then begin\n    if not B then C(1);\n  end;\n", "  if (A < 5) and not B then C(1);\n"),
            ("  if A then begin\n    if (B = 1) or (C = 2) then D;\n  end;\n", "  if A and ((B = 1) or (C = 2)) then D;\n"),
            ("  if S = ' then ' then begin\n    if (B > 1) and (C > 2) then begin\n      D;\n      E;\n    end;\n  end;\n",
             "  if (S = ' then ') and (B > 1) and (C > 2) then begin\n    D;\n    E;\n  end;\n"),
            ("  if A then begin\n    if B then begin\n      if C then D;\n    end;\n  end;\n", "  if A and B and C then D;\n"),
        ] {
            assert_eq!(after(before), expected);
        }
    }

    #[test]
    fn other_statements_and_an_else_keep_both() {
        for source in [
            "  if A then begin\n    if B then C else D;\n  end;\n",
            "  if A then begin\n    if B then C;\n  end else D;\n",
            "  if A then begin\n    if B then C;\n    D;\n  end;\n",
            "  if A then begin\n    if B then begin\n      C;\n    end else D;\n  end;\n",
            "  if A then begin\n    if B then begin\n      C;\n    end;\n    L1:\n  end;\n",
            "{$B+}\n  if A then begin\n    if B then C;\n  end;\n",
        ] {
            assert_eq!(after(source), source);
        }
    }

    fn dropped_as(source: &str, style: Elide) -> String {
        let mut sources = IndexMap::from([("P.PAS".to_owned(), source.to_owned())]);
        drop_blocks(&mut sources, 40, style);
        sources.swap_remove("P.PAS").unwrap()
    }

    fn dropped(source: &str) -> String { dropped_as(source, Elide::SameLine) }

    #[test]
    fn the_block_setting_is_respected() {
        let source = "  if A then begin\n    B;\n  end else begin\n    C;\n  end;\n";
        assert_eq!(dropped_as(source, Elide::None), source);
        assert_eq!(dropped_as(source, Elide::NextLine), "  if A then\n    B\n  else\n    C;\n");
        assert_eq!(dropped(source), "  if A then B else C;\n");
    }

    #[test]
    fn a_single_statement_needs_no_block() {
        for (before, expected) in [
            ("  if A then begin\n    goto L1;\n  end else goto L2;\n", "  if A then goto L1 else goto L2;\n"),
            ("  if A then begin\n    S := 'x;:';\n  end else begin\n    B;\n    C;\n  end;\n",
             "  if A then S := 'x;:' else begin\n    B;\n    C;\n  end;\n"),
            ("  if A then begin\n    B;\n  end else if C then begin\n    D;\n  end else begin\n    E;\n  end;\n",
             "  if A then B\n  else if C then D\n  else E;\n"),
            ("  for I := 1 to 3 do begin\n    A[I] := 0;\n  end;\n", "  for I := 1 to 3 do A[I] := 0;\n"),
            ("  if LongCondition1 then begin\n    LongStatement2(1);\n  end else B;\n",
             "  if LongCondition1 then\n    LongStatement2(1)\n  else B;\n"),
        ] {
            assert_eq!(dropped(before), expected);
        }
    }

    #[test]
    fn an_if_alone_in_an_else_joins_it() {
        let source = "  if A then begin\n    B;\n  end else begin\n    if C then begin\n      D;\n      E;\n    end else begin\n      if F then G;\n    end;\n  end;\n";
        assert_eq!(dropped(source), "  if A then B\n  else if C then begin\n    D;\n    E;\n  end else if F then G;\n");
        for more in ["    G;\n", "    if G then H;\n", "    L1:\n"] {
            let source = format!("  if A then begin\n    B;\n    C;\n  end else begin\n    if D then E;\n{more}  end;\n");
            assert_eq!(dropped(&source), source);
        }
    }

    #[test]
    fn other_blocks_stay() {
        for source in [
            "  if A then begin\n    if B then C;\n  end else D;\n",
            "  if A then begin\n    L1:\n  end else D;\n",
            "  if A then begin\n    B; { note }\n  end;\n",
            "  1: begin\n    B;\n  end;\n",
            "begin\n  B;\nend;\n",
        ] {
            assert_eq!(dropped(source), source);
        }
    }
}
