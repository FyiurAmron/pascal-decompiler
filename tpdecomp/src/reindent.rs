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

/// Count non-comment Pascal and assembly lines, including `inline` byte lists.
pub fn code_ratio(text: &str) -> (usize, usize) {
    static ASM_OPEN: OnceLock<Regex> = OnceLock::new();
    static ASM_END: OnceLock<Regex> = OnceLock::new();
    let opens_asm = ASM_OPEN.get_or_init(|| Regex::new(r"(?i)^\s*asm\b").unwrap());
    let ends_asm = ASM_END.get_or_init(|| Regex::new(r"(?i)\bend;\s*$").unwrap());
    let mut pascal = 0;
    let mut asm = 0;
    let mut in_asm = false;
    let mut inline_depth = 0;
    let mut pending_inline = false;
    let mut comment: Option<&str> = None;
    for line in text.split(['\n', '\r', '\x0b', '\x0c', '\x1c', '\x1d', '\x1e', '\u{85}', '\u{2028}', '\u{2029}']) {
        let mut code = String::new();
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
        if in_asm {
            asm += 1;
            in_asm = !code.trim().eq_ignore_ascii_case("end;");
        } else if inline_depth == 0 && opens_asm.is_match(&code) {
            asm += 1;
            pending_inline = false;
            in_asm = !ends_asm.is_match(&code);
        } else if inline_line(&code, &mut inline_depth, &mut pending_inline) {
            asm += 1;
        } else {
            pascal += 1;
        }
    }
    (pascal, asm)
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

#[cfg(feature = "python")]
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

    /// `reindent.blank_code` twin: line with comments blanked.
    #[pyfunction(name = "blank_code")]
    fn blank_code_twin(
        py: Python<'_>,
        line: &Bound<PyAny>,
    ) -> PyResult<Py<PyAny>> {
        let op = py.import("operator")?;
        let out = pyo3::types::PyList::empty(py);
        let n = line.len()?.into_pyobject(py)?.into_any();
        let mut i = 0i32.into_pyobject(py)?.into_any();
        while i.lt(&n)? {
            let ch = line.get_item(&i)?;
            if ch.eq("{")? {
                let found =
                    line.call_method1("find", ("}", &i))?;
                let end = if found.eq(-1)? {
                    op.call_method1("sub", (&n, 1))?
                } else {
                    found
                };
                let span = op.call_method1(
                    "add",
                    (op.call_method1("sub", (&end, &i))?, 1),
                )?;
                out.append(op.call_method1(
                    "mul",
                    (" ".into_pyobject(py)?, span),
                )?)?;
                i = op.call_method1("add", (&end, 1))?;
            } else if ch.eq("'")? {
                let mut j = op.call_method1("add", (&i, 1))?;
                loop {
                    if !j.lt(&n)? {
                        break;
                    }
                    if line.get_item(&j)?.eq("'")? {
                        if op
                            .call_method1("add", (&j, 1))?
                            .lt(&n)?
                            && line
                                .get_item(op.call_method1(
                                    "add",
                                    (&j, 1),
                                )?)?
                                .eq("'")?
                        {
                            j = op.call_method1("add", (&j, 2))?;
                            continue;
                        }
                        break;
                    }
                    j = op.call_method1("add", (&j, 1))?;
                }
                let span = op.call_method1(
                    "add",
                    (op.call_method1("sub", (&j, &i))?, 1),
                )?;
                out.append(op.call_method1(
                    "mul",
                    (" ".into_pyobject(py)?, span),
                )?)?;
                i = op.call_method1("add", (&j, 1))?;
            } else {
                out.append(ch)?;
                i = op.call_method1("add", (&i, 1))?;
            }
        }
        Ok("".into_pyobject(py)?.call_method1("join", (out,))?.unbind())
    }

    /// `reindent.desired_indents` twin: indent per code line.
    #[pyfunction(name = "desired_indents")]
    fn desired_indents_twin(
        py: Python<'_>,
        code_lines: &Bound<PyAny>,
    ) -> PyResult<Py<PyAny>> {
        let reindent = py.import("tpdecomp.reindent")?;
        let result = pyo3::types::PyList::empty(py);
        let mut depth: i64 = 0;
        let mut owes_level = false;
        for line in code_lines.try_iter()? {
            let line = line?;
            let stripped = line.call_method0("strip")?;
            if !stripped.is_truthy()? {
                result.append(py.None())?;
                continue;
            }
            let body_opens = owes_level
                && reindent
                    .getattr("STARTS_BLOCK")?
                    .call_method1("match", (&stripped,))?
                    .is_truthy()?;
            let level = if reindent
                .getattr("CLOSER_FIRST")?
                .call_method1("match", (&stripped,))?
                .is_truthy()?
            {
                depth - 1
            } else if owes_level && !body_opens {
                depth + 1
            } else {
                depth
            };
            let mx = py
                .import("builtins")?
                .call_method1("max", (level, 0))?;
            let indent = reindent.getattr("INDENT")?;
            result.append(
                py.import("operator")?
                    .call_method1("mul", (mx, indent))?,
            )?;
            let opened = reindent
                .getattr("OPENERS")?
                .call_method1("findall", (&line,))?
                .len()?;
            let closed = reindent
                .getattr("CLOSERS")?
                .call_method1("findall", (&line,))?
                .len()?;
            depth += opened as i64 - closed as i64;
            if depth < 0 {
                depth = 0;
            }
            let rstripped = line.call_method0("rstrip")?;
            owes_level = reindent
                .getattr("UNBRACED_THEN")?
                .call_method1("search", (&rstripped,))?
                .is_truthy()?
                && !reindent
                    .getattr("ENDS_BEGIN")?
                    .call_method1("search", (rstripped,))?
                    .is_truthy()?;
        }
        Ok(result.into_any().unbind())
    }

    /// `reindent._blank_lines` twin: blanked comment/string lines.
    #[pyfunction]
    fn blank_lines(
        py: Python<'_>,
        lines: &Bound<PyAny>,
    ) -> PyResult<Py<PyAny>> {
        let op = py.import("operator")?;
        let blanked = pyo3::types::PyList::empty(py);
        let mut in_brace = false;
        let mut in_star = false;
        for line in lines.try_iter()? {
            let line = line?;
            let out = pyo3::types::PyList::empty(py);
            let n = line.len()?.into_pyobject(py)?.into_any();
            let mut i = 0i32.into_pyobject(py)?.into_any();
            while i.lt(&n)? {
                if in_brace {
                    let end = line
                        .call_method1("find", ("}", &i))?;
                    if end.eq(-1)? {
                        out.append(op.call_method1(
                            "mul",
                            (
                                " ".into_pyobject(py)?,
                                op.call_method1("sub", (&n, &i))?,
                            ),
                        )?)?;
                        i = n.clone();
                    } else {
                        out.append(op.call_method1(
                            "mul",
                            (
                                " ".into_pyobject(py)?,
                                op.call_method1(
                                    "add",
                                    (
                                        op.call_method1(
                                            "sub",
                                            (&end, &i),
                                        )?,
                                        1,
                                    ),
                                )?,
                            ),
                        )?)?;
                        i = op.call_method1("add", (&end, 1))?;
                        in_brace = false;
                    }
                } else if in_star {
                    let end = line
                        .call_method1("find", ("*)", &i))?;
                    if end.eq(-1)? {
                        out.append(op.call_method1(
                            "mul",
                            (
                                " ".into_pyobject(py)?,
                                op.call_method1("sub", (&n, &i))?,
                            ),
                        )?)?;
                        i = n.clone();
                    } else {
                        out.append(op.call_method1(
                            "mul",
                            (
                                " ".into_pyobject(py)?,
                                op.call_method1(
                                    "add",
                                    (
                                        op.call_method1(
                                            "sub",
                                            (&end, &i),
                                        )?,
                                        2,
                                    ),
                                )?,
                            ),
                        )?)?;
                        i = op.call_method1("add", (&end, 2))?;
                        in_star = false;
                    }
                } else if line.get_item(&i)?.eq("'")? {
                    let mut j =
                        op.call_method1("add", (&i, 1))?;
                    loop {
                        if !j.lt(&n)? {
                            break;
                        }
                        if line.get_item(&j)?.eq("'")? {
                            if op
                                .call_method1("add", (&j, 1))?
                                .lt(&n)?
                                && line
                                    .get_item(op.call_method1(
                                        "add",
                                        (&j, 1),
                                    )?)?
                                    .eq("'")?
                            {
                                j = op
                                    .call_method1("add", (&j, 2))?;
                                continue;
                            }
                            break;
                        }
                        j = op.call_method1("add", (&j, 1))?;
                    }
                    out.append(op.call_method1(
                        "mul",
                        (
                            " ".into_pyobject(py)?,
                            op.call_method1(
                                "add",
                                (
                                    op.call_method1(
                                        "sub",
                                        (&j, &i),
                                    )?,
                                    1,
                                ),
                            )?,
                        ),
                    )?)?;
                    i = op.call_method1("add", (&j, 1))?;
                } else if line.get_item(&i)?.eq("{")? {
                    let end = line
                        .call_method1("find", ("}", &i))?;
                    if end.eq(-1)? {
                        out.append(op.call_method1(
                            "mul",
                            (
                                " ".into_pyobject(py)?,
                                op.call_method1("sub", (&n, &i))?,
                            ),
                        )?)?;
                        i = n.clone();
                        in_brace = true;
                    } else {
                        out.append(op.call_method1(
                            "mul",
                            (
                                " ".into_pyobject(py)?,
                                op.call_method1(
                                    "add",
                                    (
                                        op.call_method1(
                                            "sub",
                                            (&end, &i),
                                        )?,
                                        1,
                                    ),
                                )?,
                            ),
                        )?)?;
                        i = op.call_method1("add", (&end, 1))?;
                    }
                } else if line.get_item(&i)?.eq("(")?
                    && op
                        .call_method1("add", (&i, 1))?
                        .lt(&n)?
                    && line
                        .get_item(op.call_method1(
                            "add",
                            (&i, 1),
                        )?)?
                        .eq("*")?
                {
                    let end = line
                        .call_method1("find", ("*)", &i))?;
                    if end.eq(-1)? {
                        out.append(op.call_method1(
                            "mul",
                            (
                                " ".into_pyobject(py)?,
                                op.call_method1("sub", (&n, &i))?,
                            ),
                        )?)?;
                        i = n.clone();
                        in_star = true;
                    } else {
                        out.append(op.call_method1(
                            "mul",
                            (
                                " ".into_pyobject(py)?,
                                op.call_method1(
                                    "add",
                                    (
                                        op.call_method1(
                                            "sub",
                                            (&end, &i),
                                        )?,
                                        2,
                                    ),
                                )?,
                            ),
                        )?)?;
                        i = op.call_method1("add", (&end, 2))?;
                    }
                } else {
                    out.append(line.get_item(&i)?)?;
                    i = op.call_method1("add", (&i, 1))?;
                }
            }
            blanked.append(
                "".into_pyobject(py)?
                    .call_method1("join", (out,))?,
            )?;
        }
        Ok(blanked.into_any().unbind())
    }

    pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
        m.add_function(wrap_pyfunction!(reindent_plan, m)?)?;
        m.add_function(wrap_pyfunction!(blank_code_twin, m)?)?;
        m.add_function(wrap_pyfunction!(desired_indents_twin, m)?)?;
        m.add_function(wrap_pyfunction!(blank_lines, m)?)?;
        m.add_function(wrap_pyfunction!(plan_py, m)?)?;
        Ok(())
    }

    /// Unpack one pair with exact errors.
    fn unpack_pair_ri<'py>(
        item: &Bound<'py, PyAny>,
    ) -> PyResult<[Bound<'py, PyAny>; 2]> {
        let parts = crate::tpu::unpack_exact(item, 2)?;
        Ok([parts[0].clone(), parts[1].clone()])
    }

    /// `reindent._plan_py` twin: reindented text plus line lists.
    #[pyfunction]
    fn plan_py(
        py: Python<'_>,
        text: &Bound<PyAny>,
        max_col: &Bound<PyAny>,
    ) -> PyResult<Py<PyAny>> {
        let reindent = py.import("tpdecomp.reindent")?;
        let builtins = py.import("builtins")?;
        let op = py.import("operator")?;
        let lines = text.call_method1("split", ("\n",))?;
        let code = reindent
            .getattr("_blank_lines")?
            .call1((&lines,))?;
        let want = reindent
            .getattr("desired_indents")?
            .call1((code,))?;
        let indented = pyo3::types::PyList::empty(py);
        let skipped = pyo3::types::PyList::empty(py);
        for item in builtins
            .getattr("enumerate")?
            .call1((&lines,))?
            .try_iter()?
        {
            let item = item?;
            let pair = unpack_pair_ri(&item)?;
            let i = &pair[0];
            let line = &pair[1];
            let target = want.get_item(i)?;
            if target.is_none() {
                continue;
            }
            let current = op.call_method1(
                "sub",
                (
                    builtins.call_method1("len", (line,))?,
                    builtins.call_method1(
                        "len",
                        (line.call_method0("lstrip")?,),
                    )?,
                ),
            )?;
            if current.ge(&target)? {
                continue;
            }
            if op
                .call_method1(
                    "add",
                    (
                        builtins.call_method1("len", (line,))?,
                        op.call_method1(
                            "sub",
                            (&target, &current),
                        )?,
                    ),
                )?
                .gt(max_col)?
            {
                skipped.append(pyo3::types::PyTuple::new(
                    py,
                    [
                        op.call_method1("add", (i, 1))?,
                        op.call_method1(
                            "add",
                            (
                                builtins.call_method1(
                                    "len",
                                    (line,),
                                )?,
                                op.call_method1(
                                    "sub",
                                    (&target, &current),
                                )?,
                            ),
                        )?,
                    ],
                )?)?;
                continue;
            }
            lines.set_item(
                i,
                op.call_method1(
                    "add",
                    (
                        op.call_method1(
                            "mul",
                            (
                                " ".into_pyobject(py)?,
                                &target,
                            ),
                        )?,
                        line.call_method0("lstrip")?,
                    ),
                )?,
            )?;
            indented.append(op.call_method1("add", (i, 1))?)?;
        }
        Ok(pyo3::types::PyTuple::new(
            py,
            [
                "\n".into_pyobject(py)?.call_method1(
                    "join",
                    (&lines,),
                )?,
                indented.into_any(),
                skipped.into_any(),
            ],
        )?
        .into_any()
        .unbind())
    }
}
