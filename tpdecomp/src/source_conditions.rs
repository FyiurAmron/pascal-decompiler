//! Join an `if` that contains only another `if`.
//!
//! TPC 5.5 and 7.01 emit the same code for `if A then begin if B then S end`
//! and for `if A and B then S`, except where the inner one has an `else`.

use std::collections::HashSet;

use indexmap::IndexMap;

use crate::source_types::blank;

/// A joined line does not get longer than this.
const WIDTH: usize = 100;

/// The condition as an operand of `and`, or None if it is not simple text.
fn operand(condition: &str) -> Option<String> {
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
fn joined(lines: &[String], at: usize) -> Option<(String, usize)> {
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
    (text.len() <= WIDTH).then_some((text, last))
}

/// Join the conditions of all sources except those with `fixed` lines.
pub(crate) fn join(sources: &mut IndexMap<String, String>, fixed: &HashSet<String>) {
    // Complete evaluation computes both conditions of an `and`.
    if sources.values().any(|source| source.contains("$B+") || source.contains(",B+")) { return }
    for (_, source) in sources.iter_mut().filter(|(name, _)| !fixed.contains(*name)) {
        let mut lines: Vec<String> = source.split('\n').map(str::to_owned).collect();
        let mut changed = false;
        // From the end, so that inner pairs are joined first.
        for at in (0..lines.len()).rev() {
            let Some((text, last)) = joined(&lines, at) else { continue };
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

#[cfg(all(test, not(feature = "python")))]
mod tests {
    use super::*;

    fn after(source: &str) -> String {
        let mut sources = IndexMap::from([("P.PAS".to_owned(), source.to_owned())]);
        let original = sources.clone();
        join(&mut sources, &HashSet::from(["P.PAS".to_owned()]));
        assert_eq!(sources, original);
        join(&mut sources, &HashSet::new());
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
}
