//! Reindent under-indented lines in emitted Pascal.
//!
//! Twin of `reindent.py` (that file is deleted; this is the
//! only copy). Whitespace only: never adds, removes,
//! reorders, or dedents a line. All string indexing is
//! char-based to match Python exactly (`len`, slicing,
//! strip) - byte length is only ever used for regex input,
//! where just counts and booleans are read.

use std::sync::OnceLock;

use regex::Regex;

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

/// `line` with single-line comments and string literals blanked.
pub fn blank_code(line: &str) -> String {
    let chars: Vec<char> = line.chars().collect();
    let n = chars.len();
    let mut out = String::new();
    let mut i = 0;
    while i < n {
        let ch = chars[i];
        if ch == '{' {
            let mut end = None;
            for (k, c) in chars.iter().enumerate().skip(i) {
                if *c == '}' {
                    end = Some(k);
                    break;
                }
            }
            let end = end.unwrap_or(n - 1);
            for _ in i..=end {
                out.push(' ');
            }
            i = end + 1;
        } else if ch == '\'' {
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
        } else {
            out.push(ch);
            i += 1;
        }
    }
    out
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

/// Twin of `reindent.plan`: (new_text, indented, skipped).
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

pub mod bridge {
    use pyo3::prelude::*;

    /// Twin probe of `reindent.plan`.
    #[pyfunction]
    fn reindent_plan(
        text: &str,
        max_col: i64,
    ) -> (String, Vec<i64>, Vec<(i64, i64)>) {
        super::plan(text, max_col)
    }

    pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
        m.add_function(wrap_pyfunction!(reindent_plan, m)?)?;
        Ok(())
    }
}
