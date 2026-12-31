//! Reindent under-indented lines in emitted Pascal.
//!
//! Whitespace only: never adds, removes, reorders, or dedents a line.
//! String indexing is char-based; byte length is only used for regex
//! input, where just counts and booleans are read.

use std::sync::OnceLock;

use regex::Regex;

/// Count non-comment Pascal and assembly lines, including `inline` byte lists.
pub fn code_ratio(text: &str) -> (usize, usize) {
    let counts = code_counts(text);
    (counts.pascal, counts.asm)
}

#[derive(Default)]
pub struct CodeCounts {
    pub pascal: usize,
    pub asm: usize,
    pub provable: usize,
    pub likely: usize,
    pub unknown: usize,
}

/// Count emitted instruction rows separately from source lines. A raw data
/// row is one candidate, even if the instruction boundaries are unknown.
pub fn code_counts(text: &str) -> CodeCounts {
    static ASM_OPEN: OnceLock<Regex> = OnceLock::new();
    static ASM_END: OnceLock<Regex> = OnceLock::new();
    let opens_asm = ASM_OPEN.get_or_init(|| Regex::new(r"(?i)^\s*asm\b").unwrap());
    let ends_asm = ASM_END.get_or_init(|| Regex::new(r"(?i)\bend;\s*$").unwrap());
    let mut counts = CodeCounts::default();
    let mut in_asm = false;
    let mut inline_depth = 0;
    let mut pending_inline = false;
    let mut comment: Option<&str> = None;
    for line in text.split(['\n', '\r', '\x0b', '\x0c', '\x1c', '\x1d', '\x1e', '\u{85}', '\u{2028}', '\u{2029}']) {
        let mut code = String::new();
        let mut provable = false;
        let mut likely = false;
        let mut rest = line;
        while !rest.is_empty() {
            if let Some(end) = comment {
                let Some(index) = rest.find(end) else { break };
                rest = &rest[index + end.len()..];
                comment = None;
            } else if rest.starts_with('\'') {
                // Two successive quoted pieces also preserve a doubled quote.
                let end = rest[1..].find('\'').map_or(rest.len(), |index| index + 2);
                // Keep literal-only lines, but hide keywords and parentheses.
                code.push('\'');
                rest = &rest[end..];
            } else if let Some(tail) = rest.strip_prefix('{') {
                if let Some((note, _)) = tail.split_once('}') {
                    provable |= note.trim_end().ends_with(crate::s1a::NO_LIFT);
                    likely |= note.contains(crate::span_text::LIKELY);
                }
                code.push(' ');
                comment = Some("}");
                rest = tail;
            } else if let Some(tail) = rest.strip_prefix("(*") {
                code.push(' ');
                comment = Some("*)");
                rest = tail;
            } else {
                let character = rest.chars().next().unwrap();
                code.push(character);
                rest = &rest[character.len_utf8()..];
            }
        }
        if code.trim().is_empty() {
            continue;
        }
        let instruction = if in_asm {
            in_asm = !code.trim().eq_ignore_ascii_case("end;");
            in_asm && !code.trim_end().ends_with(':')
        } else if inline_depth == 0 && opens_asm.is_match(&code) {
            pending_inline = false;
            in_asm = !ends_asm.is_match(&code);
            !in_asm && code.split_whitespace().count() > 2
        } else if inline_line(&code, &mut inline_depth, &mut pending_inline) {
            code.contains('$')
        } else {
            counts.pascal += 1;
            continue;
        };
        counts.asm += 1;
        if instruction {
            if provable { counts.provable += 1 }
            else if likely { counts.likely += 1 }
            else { counts.unknown += 1 }
        }
    }
    counts
}

fn inline_line(code: &str, depth: &mut usize, pending: &mut bool) -> bool {
    static TOKENS: OnceLock<Regex> = OnceLock::new();
    let tokens = TOKENS.get_or_init(|| Regex::new(r"(?i)\binline\s*(?:\(|$)|[()]").unwrap());
    // The reserved word can precede its opening parenthesis by several
    // blank or comment-only lines. Other parentheses belong to Pascal.
    let mut code = code.trim_start();
    if std::mem::take(pending) {
        if let Some(tail) = code.strip_prefix('(') {
            *depth = 1;
            code = tail;
        }
    }
    let mut found = *depth != 0;
    for token in tokens.find_iter(code) {
        match token.as_str() {
            ")" => *depth = depth.saturating_sub(1),
            "(" if *depth == 0 => (),
            token if token.ends_with('(') => {
                found = true;
                *depth += 1;
            }
            _ => {
                found = true;
                *pending = true;
            }
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use super::code_ratio;

    #[test]
    fn inline_counts_byte_lists_and_delimiters_as_assembly() {
        let text = concat!(
            "program P;\nbegin\n",
            "  inline(\n    $90/ { nop ) }\n    { omitted inline() }\n    $90\n  );\n",
            "  if Ready then InLiNe ($90);\n",
            "  inline($90); inline(\n    $90);\n",
            "  asm nop end;\nend.\n",
        );
        assert_eq!(code_ratio(text), (3, 8));
    }

    #[test]
    fn inline_ignores_literals_comments_and_identifier_suffixes() {
        let text = concat!(
            "  WriteLn('''inline('); { inline( }\n",
            "  NotInline(1);\n",
            "  inline (* split\n     inline() *)\n",
            "  (SizeOf(Word)/\n    ')'/ { ) }\n    $90);\n",
            "  WriteLn('done');\n",
        );
        assert_eq!(code_ratio(text), (3, 4));
    }
}

fn openers_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\b(begin|asm|repeat|case)\b").expect("re"))
}

fn closers_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\b(until|end)\b").expect("re"))
}

fn closer_first_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^(end\b|until\b|else\b)").expect("re"))
}

fn unbraced_then_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\b(then|else)\s*$").expect("re"))
}

fn ends_begin_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\bbegin\s*$").expect("re"))
}

fn starts_block_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^(begin|asm|repeat|case)\b").expect("re"))
}

/// Two spaces per enclosing block, for every line (None for blanks).
pub fn desired_indents(code_lines: &[String]) -> Vec<Option<usize>> {
    let mut result = Vec::with_capacity(code_lines.len());
    let mut depth: i64 = 0;
    let mut owes_level = false;
    for line in code_lines {
        let stripped = line.trim();
        if stripped.is_empty() {
            result.push(None);
            continue;
        }
        let body_opens_block =
            owes_level && starts_block_re().is_match(stripped);
        let level = if closer_first_re().is_match(stripped) {
            depth - 1
        } else if owes_level && !body_opens_block {
            depth + 1
        } else {
            depth
        };
        result.push(Some(level.max(0) as usize * 2));

        let opened = openers_re().find_iter(line).count() as i64;
        let closed = closers_re().find_iter(line).count() as i64;
        depth += opened - closed;
        if depth < 0 {
            depth = 0;
        }

        let rstripped = line.trim_end();
        owes_level = unbraced_then_re().is_match(rstripped)
            && !ends_begin_re().is_match(rstripped);
    }
    result
}

/// Blank comments and string literals, tracking state across lines.
pub fn blank_lines(lines: &[String]) -> Vec<String> {
    let mut blanked = Vec::with_capacity(lines.len());
    let mut in_brace = false;
    let mut in_star = false;
    for line in lines {
        let chars: Vec<char> = line.chars().collect();
        let n = chars.len();
        let mut out = String::new();
        let mut i = 0;
        while i < n {
            if in_brace {
                let mut end = None;
                for (k, c) in chars.iter().enumerate().skip(i) {
                    if *c == '}' {
                        end = Some(k);
                        break;
                    }
                }
                match end {
                    None => {
                        for _ in i..n {
                            out.push(' ');
                        }
                        i = n;
                    }
                    Some(end) => {
                        for _ in i..=end {
                            out.push(' ');
                        }
                        i = end + 1;
                        in_brace = false;
                    }
                }
            } else if in_star {
                let mut end = None;
                let mut k = i;
                while k + 1 < n {
                    if chars[k] == '*' && chars[k + 1] == ')' {
                        end = Some(k);
                        break;
                    }
                    k += 1;
                }
                match end {
                    None => {
                        for _ in i..n {
                            out.push(' ');
                        }
                        i = n;
                    }
                    Some(end) => {
                        for _ in 0..end - i + 2 {
                            out.push(' ');
                        }
                        i = end + 2;
                        in_star = false;
                    }
                }
            } else if chars[i] == '\'' {
                let mut j = i + 1;
                while j < n {
                    if chars[j] == '\'' {
                        if j + 1 < n && chars[j + 1] == '\'' {
                            j += 2;
                            continue;
                        }
                        break;
                    }
                    j += 1;
                }
                for _ in 0..j - i + 1 {
                    out.push(' ');
                }
                i = j + 1;
            } else if chars[i] == '{' {
                let mut end = None;
                for (k, c) in chars.iter().enumerate().skip(i) {
                    if *c == '}' {
                        end = Some(k);
                        break;
                    }
                }
                match end {
                    None => {
                        for _ in i..n {
                            out.push(' ');
                        }
                        i = n;
                        in_brace = true;
                    }
                    Some(end) => {
                        for _ in i..=end {
                            out.push(' ');
                        }
                        i = end + 1;
                    }
                }
            } else if chars[i] == '('
                && i + 1 < n
                && chars[i + 1] == '*'
            {
                let mut end = None;
                let mut k = i;
                while k + 1 < n {
                    if chars[k] == '*' && chars[k + 1] == ')' {
                        end = Some(k);
                        break;
                    }
                    k += 1;
                }
                match end {
                    None => {
                        for _ in i..n {
                            out.push(' ');
                        }
                        i = n;
                        in_star = true;
                    }
                    Some(end) => {
                        for _ in 0..end - i + 2 {
                            out.push(' ');
                        }
                        i = end + 2;
                    }
                }
            } else {
                out.push(chars[i]);
                i += 1;
            }
        }
        blanked.push(out);
    }
    blanked
}

/// (new_text, indented, skipped).
pub fn plan(text: &str, max_col: i64) -> (String, Vec<i64>, Vec<(i64, i64)>) {
    let mut lines: Vec<String> =
        text.split('\n').map(|l| l.to_string()).collect();
    let code = blank_lines(&lines);
    let want = desired_indents(&code);

    let mut indented = Vec::new();
    let mut skipped = Vec::new();
    for (i, line) in lines.iter_mut().enumerate() {
        let target = match want[i] {
            None => continue,
            Some(t) => t as i64,
        };
        let stripped = line.trim_start();
        let current =
            line.chars().count() as i64 - stripped.chars().count() as i64;
        if current >= target {
            continue;
        }
        let len = line.chars().count() as i64;
        if len + (target - current) > max_col {
            skipped.push((i as i64 + 1, len + (target - current)));
            continue;
        }
        *line = format!("{}{}", " ".repeat(target as usize), stripped);
        indented.push(i as i64 + 1);
    }

    (lines.join("\n"), indented, skipped)
}
